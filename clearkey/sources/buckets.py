"""Buckets cloud listables (S3 / GCS / Azure) dérivés du domaine.

On devine des noms de buckets, on teste en lecture seule s'ils sont listables,
et pour un bucket ouvert on récupère les objets à l'air sensible (.env, config.*,
backup.*, *.sql…) pour les analyser. À n'utiliser que sur VOS actifs.
"""
from __future__ import annotations

import re

from ..model import Finding
from ..http import FetchError, host_of
from . import Blob, Ctx

SUFFIXES = ["", "-assets", "-static", "-media", "-uploads", "-files", "-public",
            "-private", "-backup", "-backups", "-data", "-dev", "-staging",
            "-prod", "-production", "-logs", "-cdn"]
_SENSITIVE_OBJ = re.compile(r"\.env|config|settings|secret|credential|backup|dump|"
                            r"database|\.sql|\.ya?ml|\.json|\.properties|\.key|\.pem", re.I)
_KEY = re.compile(r"<Key>([^<]+)</Key>", re.I)
MAX_OBJECTS = 15


def candidates(domain: str) -> list[str]:
    base = domain.split(".")[0].lower()
    flat = domain.replace(".", "-").lower()
    names = []
    for root in dict.fromkeys([base, flat]):
        names += [root + s for s in SUFFIXES]
    for pre in ("assets", "static", "media", "backup"):
        names.append(f"{pre}-{base}")
    return list(dict.fromkeys(names))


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
    blobs, findings, errors, seen = [], [], [], set()
    for name in candidates(domain)[:40]:
        for provider, make_url, listable in PROVIDERS:
            url = make_url(name)
            try:
                r = ctx.client.fetch(url, follow=False)
            except FetchError:
                continue
            body = (r.body[:8000].decode("utf-8", "replace") if r.body else "")
            if r.status != 200 or listable not in body.lower():
                continue
            if (name, provider) in seen:
                continue
            seen.add((name, provider))
            findings.append(Finding("BUCKET_LISTABLE", "HIGH", "high", "exposure",
                                    f"Bucket {provider} listable publiquement : {name}", url))
            # objets sensibles → récupérer et analyser (S3/GCS : clés dans le XML).
            for key in _KEY.findall(r.body.decode("utf-8", "replace"))[:200]:
                if not _SENSITIVE_OBJ.search(key):
                    continue
                obj = url + key.lstrip("/")
                try:
                    o = ctx.client.fetch(obj, follow=True)
                except FetchError:
                    continue
                if o.status == 200 and o.body.strip() and b"\0" not in o.body[:1000]:
                    blobs.append(Blob(obj, o.body.decode("utf-8", "replace"), True))
                if sum(1 for b in blobs) >= MAX_OBJECTS:
                    break
    return blobs, findings, errors
