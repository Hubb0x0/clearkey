"""Niveau B — empreinte techno/version (lecture seule, advisory NON confirmé).

On lit la version du logiciel LÀ OÙ ELLE EST DÉJÀ SERVIE EN CLAIR : balise
<meta generator>, en-têtes de réponse (Server, X-Powered-By, X-Generator…),
versions de bibliothèques JS (jQuery, Bootstrap), et fichiers readme/changelog/
manifest publics. On SIGNALE la divulgation de version — un indice utile à un
attaquant — mais on NE CONFIRME AUCUNE faille et on n'affiche AUCUN numéro de
CVE : l'advisory invite seulement à vérifier manuellement les avis de sécurité
de cette version. Aucun payload n'est envoyé ; tout est du GET.
"""
from __future__ import annotations

import re

from ..model import Finding
from ..http import FetchError

_GENERATOR = re.compile(
    rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I)
_JQUERY = re.compile(rb'jquery[.\-/]?v?(\d+\.\d+(?:\.\d+)?)', re.I)
_JQ_VER = re.compile(rb'jQuery\s+v?(\d+\.\d+\.\d+)')
_BOOTSTRAP = re.compile(rb'bootstrap[@/.\-]?v?(\d+\.\d+\.\d+)', re.I)
_VER_NUM = re.compile(r'(\d+\.\d+(?:\.\d+)?)')
# "Apache/2.4.41", "nginx/1.18.0", "PHP/7.4.3", "Express/4.17" → (nom, version)
_HEADER_VER = re.compile(r'([A-Za-z][\w .+#-]*?)[/ ]v?(\d+\.\d+(?:\.\d+)?)')

# En-têtes qui divulguent couramment une version.
TECH_HEADERS = ("Server", "X-Powered-By", "X-Generator", "X-Drupal-Version",
                "X-Shopify-Stage")

# Fichiers de version publics : (chemin, marqueur attendu, regex version, techno).
# Le marqueur évite les soft-404 (page d'app renvoyée en 200).
VERSION_FILES = [
    ("/readme.html", b"wordpress",
     re.compile(rb"[Vv]ersion\s+(\d+\.\d+(?:\.\d+)?)"), "WordPress"),
    ("/CHANGELOG.txt", b"drupal",
     re.compile(rb"[Dd]rupal\s+(\d+\.\d+(?:\.\d+)?)"), "Drupal"),
    ("/administrator/manifests/files/joomla.xml", b"<version",
     re.compile(rb"<version>\s*([\d.]+)"), "Joomla"),
]


def collect(ctx):
    findings = []
    seen = set()   # (techno_lower, version) → une seule entrée par couple

    def add(tech, ver, source, conf="medium"):
        tech = (tech or "").strip().strip(".")
        ver = (ver or "").strip()
        if not tech or not ver:
            return
        key = (tech.lower(), ver)
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(
            "VERSION_DISCLOSURE", "LOW", conf, "exposure",
            f"Version divulguée : {tech} {ver} — vérifier les avis de sécurité "
            f"connus (non confirmé)", source))

    home = ctx.home
    if home is not None and getattr(home, "body", b""):
        body = home.body
        url = home.url or (ctx.root + "/")

        # 1. <meta name="generator" content="WordPress 6.2.1">
        m = _GENERATOR.search(body)
        if m:
            g = m.group(1).decode("utf-8", "replace")
            vm = _VER_NUM.search(g)
            if vm:
                tech = re.sub(r"\s*[\d.].*$", "", g).strip() or g
                add(tech, vm.group(1), url)

        # 2. bibliothèques JS courantes citées dans le HTML.
        for rx, tech in ((_JQUERY, "jQuery"), (_JQ_VER, "jQuery"),
                         (_BOOTSTRAP, "Bootstrap")):
            mm = rx.search(body)
            if mm:
                add(tech, mm.group(1).decode("utf-8", "replace"), url)

        # 3. en-têtes de réponse.
        for hname in TECH_HEADERS:
            val = home.header(hname)
            if not val:
                continue
            hm = _HEADER_VER.search(val)
            if hm:
                add(hm.group(1), hm.group(2), f"{url} (en-tête {hname})")
        for hname in ("X-AspNet-Version", "X-AspNetMvc-Version"):
            val = home.header(hname)
            if val:
                vm = _VER_NUM.search(val)
                if vm:
                    add("ASP.NET", vm.group(1), f"{url} (en-tête {hname})")

    # 4. fichiers de version publics (GET supplémentaires : zone grise étendue).
    if getattr(ctx, "aggressive_discovery", False):
        for path, marker, rx, tech in VERSION_FILES:
            try:
                r = ctx.client.fetch(ctx.root + path, follow=False)
            except FetchError:
                continue
            if r.status != 200 or not r.body:
                continue
            head = r.body[:20000]
            if marker not in head.lower():
                continue                       # pas la bonne page : anti-soft-404
            mm = rx.search(head)
            if mm:
                add(tech, mm.group(1).decode("utf-8", "replace"),
                    ctx.root + path, conf="high")

    return [], findings, []
