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
    return blobs, findings, errors
