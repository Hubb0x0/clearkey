"""Buckets cloud listables (S3 / GCS / Azure) dérivés du domaine.

On devine des noms de buckets ciblés sur le domaine, on teste en lecture seule
s'ils sont listables, et pour un bucket ouvert on récupère les objets à l'air
sensible pour les analyser. À n'utiliser que sur VOS actifs.

Fiabilité : un bucket n'est attribué à l'utilisateur (confiance « high ») que si
son nom contient le domaine/la base. Un nom générique (liste élargie via
--bucket-aggressive) est signalé en confiance « low », à vérifier. Nombre de
requêtes et d'objets plafonnés par URL (prévisible et discret).
"""
from __future__ import annotations

import re

from ..model import Finding
from ..http import FetchError, host_of
from . import Blob, Ctx

# Suffixes ciblés (tous accolés à la base → appartenance fiable).
DEFAULT_SUFFIXES = ["", "-assets", "-static", "-media", "-uploads", "-files",
                    "-backup", "-backups", "-prod", "-dev"]
# Élargissement (--bucket-aggressive) : plus de suffixes + quelques noms génériques.
EXTRA_SUFFIXES = ["-public", "-private", "-data", "-staging", "-production",
                  "-logs", "-cdn", "-images", "-img", "-www", "-app", "-api"]
GENERIC_NAMES = ["assets", "static", "media", "backup", "backups", "uploads", "files"]

_SENSITIVE_OBJ = re.compile(r"\.env|config|settings|secret|credential|backup|dump|"
                            r"database|\.sql|\.ya?ml|\.json|\.properties|\.key|\.pem", re.I)
_KEY = re.compile(r"<Key>([^<]+)</Key>", re.I)


def _base_flat(domain: str) -> tuple[str, str]:
    return domain.split(".")[0].lower(), domain.replace(".", "-").lower()


def candidates(domain: str, aggressive: bool = False) -> list[str]:
    base, flat = _base_flat(domain)
    suffixes = DEFAULT_SUFFIXES + (EXTRA_SUFFIXES if aggressive else [])
    names = []
    for root in dict.fromkeys([base, flat]):
        names += [root + s for s in suffixes]
    # noms préfixés (contiennent toujours la base → fiables)
    for pre in ("assets", "static", "media", "backup"):
        names.append(f"{pre}-{base}")
    if aggressive:
        names += GENERIC_NAMES  # noms génériques : appartenance non garantie
    return list(dict.fromkeys(names))


def _owns(name: str, base: str, flat: str) -> bool:
    """Le nom appartient-il vraisemblablement à l'utilisateur (contient sa base) ?"""
    low = name.lower()
    return (base and base in low) or (flat and flat in low)


def _s3(b): return f"https://{b}.s3.amazonaws.com/"
def _gcs(b): return f"https://storage.googleapis.com/{b}/"
def _azure(b): return f"https://{b}.blob.core.windows.net/?comp=list&restype=container"


PROVIDERS = [("S3", _s3, "<listbucketresult"),
             ("Google Cloud Storage", _gcs, "<listbucketresult"),
             ("Azure Blob", _azure, "<enumerationresults")]


def collect(ctx: Ctx):
    if not ctx.do_buckets:
        return [], [], []
    domain = host_of(ctx.base_url) or host_of(ctx.root)
    base, flat = _base_flat(domain)
    blobs, findings, errors, seen = [], [], [], set()
    requests = objects = 0
    max_req, max_obj = ctx.bucket_max_requests, ctx.bucket_max_objects
    done = False  # cap d'objets atteint → on sort aussi de la boucle externe

    for name in candidates(domain, aggressive=ctx.bucket_aggressive):
        if done or requests >= max_req:
            break
        owns = _owns(name, base, flat)
        for provider, make_url, listable in PROVIDERS:
            if done or requests >= max_req:
                break
            requests += 1
            url = make_url(name)
            try:
                r = ctx.client.fetch(url, follow=False)
            except FetchError:
                continue
            body = r.body[:8000].decode("utf-8", "replace") if r.body else ""
            if r.status != 200 or listable not in body.lower() or (name, provider) in seen:
                continue
            seen.add((name, provider))
            sev, conf = ("HIGH", "high") if owns else ("MEDIUM", "low")
            note = "" if owns else " (nom générique — appartenance à vérifier)"
            findings.append(Finding("BUCKET_LISTABLE", sev, conf, "exposure",
                                    f"Bucket {provider} listable publiquement : {name}{note}", url))
            for key in _KEY.findall(r.body.decode("utf-8", "replace"))[:200]:
                if objects >= max_obj:
                    done = True
                    break
                if requests >= max_req or not _SENSITIVE_OBJ.search(key):
                    continue
                obj = url + key.lstrip("/")
                requests += 1
                try:
                    o = ctx.client.fetch(obj, follow=True)
                except FetchError:
                    continue
                if o.status == 200 and o.body.strip() and b"\0" not in o.body[:1000]:
                    blobs.append(Blob(obj, o.body.decode("utf-8", "replace"), True))
                    objects += 1
    return blobs, findings, errors
