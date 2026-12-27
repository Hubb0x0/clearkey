"""Endpoints qui recrachent de la config, et en-têtes de réponse.

- Spring Boot /actuator/env et /configprops : JSON aplati en lignes clé=valeur.
- phpinfo / info.php, pages de debug.
- endpoints JSON de config : /api/config, /api/settings, /api/v1/me…
- introspection GraphQL (POST lecture seule) → signale seulement si activée.
- en-têtes de réponse : X-Api-Key et équivalents.
Les valeurs masquées (******) sont écartées par les détecteurs (gabarits).
"""
from __future__ import annotations

import json

from ..model import Finding
from ..http import FetchError
from . import Blob, Ctx

ACTUATOR = ["/actuator/env", "/actuator/configprops", "/env", "/configprops"]
DEBUG = ["/phpinfo.php", "/info.php", "/test.php", "/debug", "/_debugbar/open",
         "/_profiler/latest", "/server-info", "/server-status"]
JSON_ENDPOINTS = ["/api/config", "/api/settings", "/api/v1/config", "/api/v1/settings",
                  "/api/v1/me", "/api/me", "/api/env", "/config", "/settings"]
GRAPHQL = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]
# En-têtes qui ne devraient jamais porter de secret.
SECRET_HEADERS = ["X-Api-Key", "X-API-Key", "Apikey", "X-Auth-Token", "X-Access-Token",
                  "X-Amz-Security-Token", "X-Secret", "X-Token", "Authorization"]
_INTROSPECTION = b'{"query":"{__schema{queryType{name}}}"}'


def _walk(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                yield from _walk(v, key)
            elif isinstance(v, str):
                yield key, v
    elif isinstance(obj, list):
        for it in obj:
            yield from _walk(it, prefix)


def collect(ctx: Ctx):
    blobs, findings, errors = [], [], []
    c = ctx.client

    # 1. Spring actuator → JSON aplati en clé=valeur, bare=True.
    for path in ACTUATOR:
        try:
            r = c.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status != 200 or not r.body:
            continue
        if "json" not in r.ctype.lower() and not r.body.lstrip().startswith(b"{"):
            continue
        try:
            data = json.loads(r.body.decode("utf-8", "replace"))
        except ValueError:
            continue
        lines = []
        for key, val in _walk(data):
            name = key[:-6] if key.endswith(".value") else key
            lines.append(f"{name}={val}")
        if lines:
            blobs.append(Blob(ctx.root + path, "\n".join(lines), True))
            findings.append(Finding("ACTUATOR_EXPOSED", "HIGH", "high", "exposure",
                                    f"Endpoint de configuration exposé : {path}", ctx.root + path))

    # 2. phpinfo / debug.
    for path in DEBUG:
        try:
            r = c.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status == 200 and r.body.strip():
            low = r.body[:4000].lower()
            if any(s in low for s in (b"phpinfo()", b"php version", b"stack trace",
                                      b"whoops", b"debug", b"server-info", b"environment")):
                blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), False))
                findings.append(Finding("DEBUG_PAGE", "MEDIUM", "high", "exposure",
                                        f"Page de debug/info accessible : {path}", ctx.root + path))

    # 3. endpoints JSON de config.
    for path in JSON_ENDPOINTS:
        try:
            r = c.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status == 200 and r.body.strip():
            ctype = r.ctype.lower()
            if "json" in ctype or r.body.lstrip()[:1] in (b"{", b"["):
                blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), True))

    # 4. introspection GraphQL (POST lecture seule) — signale seulement si ouverte.
    for path in GRAPHQL:
        try:
            r = c.fetch(ctx.root + path, method="POST", follow=False,
                        headers={"Content-Type": "application/json"}, data=_INTROSPECTION)
        except FetchError:
            continue
        if r.status == 200 and b"__schema" in r.body:
            findings.append(Finding("GRAPHQL_INTROSPECTION", "LOW", "high", "exposure",
                                    f"Introspection GraphQL activée : {path}", ctx.root + path))

    # 5. en-têtes de réponse (sur la page d'accueil si on l'a, sinon la racine).
    resp = ctx.home
    if resp is None:
        try:
            resp = c.fetch(ctx.root + "/", follow=True)
        except FetchError:
            resp = None
    if resp is not None:
        for name in SECRET_HEADERS:
            val = resp.header(name)
            if val and name.lower() == "authorization" and val.lower().startswith(("basic ", "bearer ")):
                pass  # souvent un écho d'auth envoyé, pas une fuite ; on scanne la valeur quand même
            if val and len(val) >= 8:
                blobs.append(Blob(f"{resp.url} (en-tête {name})", f"{name}: {val}", True))
    return blobs, findings, errors
