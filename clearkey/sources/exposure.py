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

# --- Zone grise « max » (lecture seule, --deep-paths/--thorough) --------------
AGGR_LISTING_DIRS = ["/logs/", "/log/", "/db/", "/database/", "/sql/", "/dump/",
                     "/export/", "/data/", "/storage/", "/cache/", "/tmp/", "/temp/",
                     "/.svn/", "/.hg/", "/vendor/", "/node_modules/", "/app/",
                     "/includes/", "/inc/", "/wp-content/uploads/", "/sites/default/files/"]
AGGR_ARCHIVES = ["/backup.rar", "/backup.7z", "/backup.tar", "/www.tar.gz", "/wwwroot.zip",
                 "/app.zip", "/source.zip", "/src.zip", "/release.zip", "/export.sql",
                 "/full_backup.sql", "/all-databases.sql", "/dump.tar.gz", "/files.zip",
                 "/media.zip", "/uploads.zip", "/htdocs.zip", "/clone.zip"]
AGGR_GIT_FILES = ["/.git/index", "/.git/ORIG_HEAD", "/.git/FETCH_HEAD",
                  "/.git/refs/heads/master", "/.git/refs/heads/main",
                  "/.git/logs/refs/heads/master", "/.git/logs/refs/heads/main",
                  "/.svn/wc.db", "/.svn/entries", "/.hg/hgrc", "/.hg/requires",
                  "/.bzr/branch/branch.conf"]


def _host_archives(host: str) -> list[str]:
    """Sauvegardes nommées d'après l'hôte : example.com.zip, example.sql… (borné)."""
    names, parts = {host}, host.split(".")
    if host.startswith("www."):
        names.add(host[4:])
    if len(parts) >= 2:
        names.add(parts[-2])      # 'example'
    names.add(parts[0])           # premier label
    return [f"/{n}{ext}" for n in names
            for ext in (".zip", ".tar.gz", ".sql", ".tar", ".7z")]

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

# --- Validation du CONTENU d'une archive ------------------------------------
# Un 200 ne prouve rien : un site qui renvoie sa page d'accueil (HTML, 200) pour
# TOUT chemin ferait passer /backup.zip, /dump.sql… pour des sauvegardes exposées
# (faux positif massif). On exige donc que le corps SOIT réellement l'archive
# annoncée : magic bytes par extension (binaire), ou marqueurs SQL (texte).
_ARCHIVE_MAGIC = (
    (".zip", (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    (".tgz", (b"\x1f\x8b",)), (".tar.gz", (b"\x1f\x8b",)), (".gz", (b"\x1f\x8b",)),
    (".7z", (b"7z\xbc\xaf\x27\x1c",)),
    (".rar", (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01")),
    (".bz2", (b"BZh",)), (".xz", (b"\xfd7zXZ\x00",)),
)
_SQL_MARKERS = (b"insert into", b"create table", b"drop table", b"alter table",
                b"-- mysql", b"-- dump", b"mysqldump", b"pg_dump", b"begin transaction",
                b"create database", b"lock tables", b"values (")


def _looks_html(body: bytes, ctype: str) -> bool:
    head = body[:600].lstrip().lower()
    return ("html" in (ctype or "").lower()
            or head.startswith(b"<!doctype") or head.startswith(b"<html")
            or head.startswith(b"<head") or head.startswith(b"<body"))


def _real_archive(path: str, body: bytes, ctype: str) -> bool:
    """Vrai si le corps EST l'archive annoncée (pas une page HTML renvoyée en 200)."""
    if _looks_html(body, ctype):
        return False
    low = path.lower()
    if low.endswith(".sql"):                       # dump SQL : texte, pas de magic bytes
        return any(m in body[:8000].lower() for m in _SQL_MARKERS)
    if low.endswith(".tar"):                        # tar POSIX : "ustar" à l'offset 257
        return body[257:262] == b"ustar"
    for ext, magics in _ARCHIVE_MAGIC:
        if low.endswith(ext):
            return any(body.startswith(m) for m in magics)
    return b"\x00" in body[:4000]                   # extension inconnue : au moins du binaire


def collect(ctx: Ctx):
    blobs, findings, errors = [], [], []
    c, host = ctx.client, host_of(ctx.root)
    aggr = getattr(ctx, "aggressive_discovery", False)
    listing_dirs = LISTING_DIRS + AGGR_LISTING_DIRS if aggr else LISTING_DIRS
    archives = ARCHIVES + AGGR_ARCHIVES + _host_archives(host) if aggr else ARCHIVES
    git_files = GIT_FILES + AGGR_GIT_FILES if aggr else GIT_FILES

    # 1. Listings de répertoire ouverts.
    for d in listing_dirs:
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
    for path in archives:
        try:
            r = c.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status != 200 or not r.body:
            continue
        # Hôte catch-all : renvoie sa page passe-partout pour tout chemin → pas une archive.
        if getattr(ctx, "soft404", None) is not None and ctx.soft404.matches(r.body):
            continue
        # Le corps doit VRAIMENT être l'archive annoncée (magic bytes / SQL), pas
        # une page HTML renvoyée en 200. Sinon : faux positif → écarté.
        if not _real_archive(path, r.body, r.ctype):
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
        for path in git_files:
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
