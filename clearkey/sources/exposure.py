"""Listings de répertoire, archives de sauvegarde, et dépôts .git exposés.

Lecture seule. Pour un listing ouvert, on récupère les fichiers à l'air config/
backup qui y figurent et on les analyse. Pour un .git exposé, on lit les fichiers
texte directement atteignables (config, HEAD, logs) — souvent une URL de remote
avec identifiants —, sans reconstruire le dépôt.
"""
from __future__ import annotations

import re

from ..model import Finding
from ..http import FetchError, join, same_host, host_of
from . import Blob, Ctx

LISTING_DIRS = ["/", "/backup/", "/backups/", "/config/", "/conf/", "/uploads/",
                "/files/", "/old/", "/tmp/", "/dist/", "/private/", "/.git/"]
ARCHIVES = ["/backup.zip", "/backup.tar.gz", "/backup.sql", "/backup.tgz",
            "/dump.sql", "/database.sql", "/db.sql", "/site.tar.gz", "/www.zip",
            "/html.zip", "/public_html.zip", "/web.zip", "/data.sql"]
GIT_FILES = ["/.git/config", "/.git/HEAD", "/.git/logs/HEAD",
             "/.git/COMMIT_EDITMSG", "/.git/description", "/.git/packed-refs"]

# Endpoints PUBLICS (GET, aucune authentification, aucune action déclenchée) connus
# pour divulguer des secrets en clair — adossés à des CVE. On ne récupère que la
# réponse et on la fait passer dans les détecteurs, exactement comme phpinfo ou un
# dump /actuator/env. RÈGLE : GET seul ; jamais un POST/exploit qui modifie l'état
# ou déclenche un envoi (ce qui exclut p. ex. Post SMTP CVE-2025-11833, dont le
# chemin passe par un POST lostpassword). Chaque entrée porte des « marqueurs »
# qui confirment que la réponse est bien la fuite, pas une page générique.
# Pour en ajouter : une ligne {path, rule, severity, title, markers} suffit.
KNOWN_LEAKS = [
    {"path": "/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings",
     "rule": "GRAVITY_SMTP_LEAK", "severity": "HIGH",
     "title": "Gravity SMTP : rapport système exposé sans authentification "
              "(CVE-2026-4020) — identifiants e-mail et clés d'API en clair",
     "markers": (b"gravitysmtp_admin_config", b"system_report_clipboard")},
]
_LISTING = re.compile(rb"<title>\s*index of\s*/|directory listing for|\[to parent directory\]", re.I)
_HREF = re.compile(rb"""href\s*=\s*["']?([^"'\s>?#]+)""", re.I)
_INTERESTING = re.compile(r"\.(env|sql|ya?ml|json|properties|conf|cfg|ini|php|bak|old|log|key|pem)$"
                          r"|config|secret|backup|dump|credential", re.I)
_TEXT_ARCHIVE = re.compile(r"\.sql$", re.I)


def collect(ctx: Ctx):
    blobs, findings, errors = [], [], []
    c, host = ctx.client, host_of(ctx.root)

    # 1. Listings de répertoire ouverts.
    for d in LISTING_DIRS:
        try:
            r = c.fetch(ctx.root + d, follow=False)
        except FetchError:
            continue
        if r.status != 200 or not _LISTING.search(r.body[:4000]):
            continue
        findings.append(Finding("DIR_LISTING", "MEDIUM", "high", "exposure",
                                f"Listing de répertoire activé : {d}", ctx.root + d))
        for href in _HREF.findall(r.body):
            name = href.decode("utf-8", "replace")
            target = join(ctx.root + d, name)
            if not same_host(target, host) or not _INTERESTING.search(name):
                continue
            try:
                fr = c.fetch(target, follow=False)
            except FetchError:
                continue
            if fr.status == 200 and fr.body.strip() and "html" not in fr.ctype.lower():
                blobs.append(Blob(target, fr.body.decode("utf-8", "replace"), True))

    # 2. Archives de sauvegarde.
    for path in ARCHIVES:
        try:
            r = c.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status != 200 or not r.body:
            continue
        sev = "CRITICAL" if path.endswith(".sql") else "HIGH"
        findings.append(Finding("BACKUP_ARCHIVE", sev, "high", "exposure",
                                f"Archive de sauvegarde accessible : {path}", ctx.root + path))
        if _TEXT_ARCHIVE.search(path) and b"\0" not in r.body[:1000]:
            blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), True))

    # 3. Dépôt .git exposé.
    try:
        probe = c.fetch(ctx.root + "/.git/config", follow=False)
    except FetchError:
        probe = None
    if probe is not None and probe.status == 200 and b"[core]" in probe.body.lower():
        findings.append(Finding("GIT_EXPOSED", "HIGH", "high", "exposure",
                                "Dépôt .git accessible publiquement", ctx.root + "/.git/"))
        for path in GIT_FILES:
            try:
                r = c.fetch(ctx.root + path, follow=False)
            except FetchError:
                continue
            if r.status == 200 and r.body.strip() and b"\0" not in r.body[:1000]:
                blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), True))

    # 4. Endpoints CVE connus qui fuitent des secrets (GET seul, lecture pure).
    for leak in KNOWN_LEAKS:
        try:
            r = c.fetch(ctx.root + leak["path"], follow=False)
        except FetchError:
            continue
        if r.status != 200 or not r.body:
            continue
        low = r.body[:40000].lower()
        if not any(m in low for m in leak["markers"]):
            continue                         # réponse générique : pas la fuite
        findings.append(Finding(leak["rule"], leak["severity"], "high", "exposure",
                                leak["title"], ctx.root + leak["path"]))
        blobs.append(Blob(ctx.root + leak["path"], r.body.decode("utf-8", "replace"), True))
    return blobs, findings, errors
