"""Reconstruction d'un dépôt .git exposé (lecture seule, 100 % stdlib).

Quand `/.git/` est servi en clair (fréquent), on ne se contente pas de signaler
l'exposition : on télécharge les objets Git et on reconstruit le CONTENU — fichiers
suivis (via `.git/index`) ET historique (commits accessibles via refs/logs). Les
secrets « supprimés » d'un `.env` restent dans l'historique : c'est souvent là
qu'on trouve les vrais identifiants.

Tout est en GET + décompression zlib locale. Aucune écriture, aucune exécution.
Bornes strictes (nombre d'objets, taille) pour rester rapide et non abusif.
"""
from __future__ import annotations

import re
import zlib

from ..http import FetchError
from . import Blob

GIT_MAX_OBJECTS = 500          # plafond total d'objets récupérés par hôte
GIT_MAX_COMMITS = 60           # plafond de commits d'historique remontés
GIT_MAX_BLOB = 3_000_000       # on ne scanne pas un blob plus gros (binaire/média)

_SHA = re.compile(rb"\b[0-9a-f]{40}\b")
_TREE = re.compile(rb"^tree ([0-9a-f]{40})", re.M)
_PARENT = re.compile(rb"^parent ([0-9a-f]{40})", re.M)
# Chemins « config » : valeurs sans guillemets autorisées (bare=True) ; le reste
# est du code source (bare=False) pour éviter les faux positifs sur des noms de var.
_CONFIG = re.compile(r"\.(env|ya?ml|ini|cfg|conf|properties|toml|json|txt|sh|bash|"
                     r"pem|key|p12|pfx|npmrc|netrc|htpasswd)$|(^|/)\.?env|secrets?|credential",
                     re.I)
_REFS = ("/HEAD", "/ORIG_HEAD", "/FETCH_HEAD", "/packed-refs", "/logs/HEAD",
         "/refs/heads/main", "/refs/heads/master", "/refs/heads/develop",
         "/refs/remotes/origin/HEAD", "/refs/remotes/origin/main")


def _looks_git(body: bytes) -> bool:
    b = body.lstrip()
    return b.startswith(b"ref:") or bool(re.match(rb"^[0-9a-f]{40}\s*$", b))


def _get(client, url):
    try:
        r = client.fetch(url, follow=False)
    except FetchError:
        return None
    if r.status != 200 or not r.body:
        return None
    return r.body


def _object(client, base, sha, cache):
    """Récupère et décompresse un objet loose. Renvoie (type, payload) ou None."""
    if sha in cache:
        return cache[sha]
    cache[sha] = None
    raw = _get(client, f"{base}/objects/{sha[:2]}/{sha[2:]}")
    if raw is None:
        return None
    try:
        data = zlib.decompress(raw)
    except zlib.error:
        return None
    nul = data.find(b"\0")
    if nul < 0:
        return None
    typ = data[:nul].split(b" ", 1)[0].decode("ascii", "replace")
    out = (typ, data[nul + 1:])
    cache[sha] = out
    return out


def _parse_index(body: bytes):
    """[(chemin, sha_hex)] à partir de .git/index (DIRC v2/v3). Robuste : s'arrête
    proprement au moindre doute."""
    out = []
    if body[:4] != b"DIRC" or len(body) < 12:
        return out
    count = int.from_bytes(body[8:12], "big")
    p = 12
    for _ in range(min(count, GIT_MAX_OBJECTS)):
        if p + 62 > len(body):
            break
        sha = body[p + 40:p + 60].hex()
        start = p + 62
        end = body.find(b"\0", start)
        if end < 0:
            break
        name = body[start:end].decode("utf-8", "replace")
        out.append((name, sha))
        total = 62 + (end - start) + 1          # jusqu'au NUL inclus
        p += ((total + 7) // 8) * 8             # entrées alignées sur 8 octets
    return out


def _parse_tree(payload: bytes):
    """[(nom, sha_hex, est_sous_arbre)] à partir d'un objet tree."""
    out, i, n = [], 0, len(payload)
    while i < n:
        j = payload.find(b"\0", i)
        if j < 0 or j + 21 > n:
            break
        mode_name = payload[i:j]
        sha = payload[j + 1:j + 21].hex()
        if b" " in mode_name:
            mode, name = mode_name.split(b" ", 1)
            out.append((name.decode("utf-8", "replace"), sha, mode.startswith(b"4")))
        i = j + 21
    return out


def _walk_tree(client, base, sha, prefix, cache, blobs_out, budget):
    """Parcourt un arbre → accumule (chemin, sha) de blobs. budget = [restant]."""
    if budget[0] <= 0:
        return
    obj = _object(client, base, sha, cache)
    if not obj or obj[0] != "tree":
        return
    for name, child, is_tree in _parse_tree(obj[1]):
        if budget[0] <= 0:
            return
        path = f"{prefix}{name}"
        if is_tree:
            _walk_tree(client, base, child, path + "/", cache, blobs_out, budget)
        else:
            if child not in blobs_out:
                blobs_out[child] = path
                budget[0] -= 1


def collect(ctx):
    base = ctx.root + "/.git"
    head = _get(ctx.client, base + "/HEAD")
    if head is None or not _looks_git(head):
        return [], [], []        # pas de .git exposé → rien (silencieux)

    from ..model import Finding
    findings = [Finding("GIT_DIR_EXPOSED", "HIGH", "high", "exposure",
                        "Dépôt .git exposé — code et historique reconstructibles",
                        base + "/")]
    cache: dict = {}
    blobs_to_scan: dict = {}     # sha -> chemin
    budget = [GIT_MAX_OBJECTS]

    # 1) fichiers SUIVIS via l'index
    idx = _get(ctx.client, base + "/index")
    if idx:
        for path, sha in _parse_index(idx):
            if budget[0] <= 0:
                break
            if sha not in blobs_to_scan:
                blobs_to_scan[sha] = path
                budget[0] -= 1

    # 2) HISTORIQUE : commits accessibles via refs/logs → arbres → blobs
    commit_shas: list = []
    seen_commit = set()
    for ref in _REFS:
        body = _get(ctx.client, base + ref)
        if not body:
            continue
        for m in _SHA.findall(body):
            s = m.decode()
            if s not in seen_commit:
                seen_commit.add(s)
                commit_shas.append(s)

    walked = 0
    queue = list(commit_shas)
    while queue and walked < GIT_MAX_COMMITS and budget[0] > 0:
        csha = queue.pop(0)
        obj = _object(ctx.client, base, csha, cache)
        if not obj or obj[0] != "commit":
            continue
        walked += 1
        mt = _TREE.search(obj[1])
        if mt:
            _walk_tree(ctx.client, base, mt.group(1).decode(), "", cache,
                       blobs_to_scan, budget)
        for mp in _PARENT.findall(obj[1]):
            s = mp.decode()
            if s not in seen_commit:
                seen_commit.add(s)
                queue.append(s)

    # 3) récupère et analyse chaque blob
    blobs, errors = [], []
    for sha, path in blobs_to_scan.items():
        obj = _object(ctx.client, base, sha, cache)
        if not obj or obj[0] != "blob":
            continue
        payload = obj[1]
        if not payload or len(payload) > GIT_MAX_BLOB or b"\0" in payload[:4096]:
            continue                                   # binaire/média : on saute
        bare = bool(_CONFIG.search(path))
        text = payload.decode("utf-8", "replace")
        blobs.append(Blob(f"{base} (git:{path})", text, bare))
    return blobs, findings, errors
