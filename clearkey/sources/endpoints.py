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
# --- APIs qui ne répondent qu'en POST (interrogation pure, aucune action) ------
_POST_CAP = 16000                 # capture bornée d'une réponse POST (lecture)
_JSON_CT = {"Content-Type": "application/json"}
# #1 GraphQL : sonde bénigne qui déclenche les suggestions de champs quand
#    l'introspection est coupée → fuite de schéma, SANS exécution (erreur de
#    validation : le champ n'existe pas, la requête n'est jamais exécutée).
_GQL_SUGGEST = b'{"query":"{ __clearkey_probe_field__ }"}'
# #2 JSON-RPC : énumération des méthodes d'un RPC interne exposé.
RPC_PATHS = ["/rpc", "/jsonrpc", "/api/rpc", "/api/jsonrpc", "/json_rpc", "/api/v1/rpc"]
_RPC_DISCOVER = b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","params":[]}'
_RPC_LIST = b'{"jsonrpc":"2.0","id":1,"method":"system.listMethods","params":[]}'
# #3 Elasticsearch/OpenSearch : index ouvert (requête vide, taille bornée).
ES_PATHS = ["/_search", "/_all/_search"]
_ES_QUERY = b'{"query":{"match_all":{}},"size":5}'

# --- Zone grise « max » (lecture seule, --deep-paths/--thorough) --------------
AGGR_ACTUATOR = ["/manage/env", "/management/env", "/admin/env", "/actuator/env/",
                 "/management/configprops", "/manage/configprops", "/env.json"]
AGGR_JSON_ENDPOINTS = ["/api/v1/env", "/api/debug", "/api/internal/config",
                       "/api/admin/config", "/api/config.json", "/app-config.json",
                       "/runtime-config.json", "/assets/config.json"]
# Debug/info à MARQUEURS forts (GET pur). On ne signale QUE si un marqueur unique
# est présent → quasi aucun faux positif. (chemin, marqueurs, gravité)
AGGR_DEBUG = [
    ("/elmah.axd", (b"Error Log for", b"elmah"), "HIGH"),
    ("/trace.axd", (b"Application Trace", b"Request Details"), "HIGH"),
    ("/debug/vars", (b"cmdline", b"memstats"), "MEDIUM"),
    ("/metrics", (b"# HELP ", b"# TYPE "), "LOW"),
    ("/telescope/requests", (b"Telescope", b"laravel"), "HIGH"),
    ("/_ignition/health-check", (b"can_execute_commands", b"ignition"), "HIGH"),
    ("/horizon/api/stats", (b"throughput", b"queues"), "MEDIUM"),
    ("/rails/info/properties", (b"Ruby version", b"Rails version"), "MEDIUM"),
    ("/_profiler/phpinfo", (b"phpinfo()", b"PHP Version"), "HIGH"),
    ("/debug/default/view", (b"Yii Debugger", b"yii\\debug", b"yii-debug"), "HIGH"),
    ("/index.php?r=debug/default/view", (b"Yii Debugger", b"yii\\debug"), "HIGH"),
]
# Misconfigs prouvables par un simple GET (niveau A étendu) : installeurs laissés
# en place, outils d'admin BDD et consoles accessibles. Marqueurs forts → on ne
# signale QUE si la page attendue est bien servie (anti-soft-404). Lecture seule :
# on constate l'exposition, on ne s'y connecte pas et on n'exécute rien.
AGGR_MISCONFIG = [
    ("/wp-admin/install.php", (b"wordpress",), "HIGH"),
    ("/wp-admin/setup-config.php", (b"setup-config", b"wp-config"), "HIGH"),
    ("/installation/index.php", (b"joomla",), "HIGH"),
    ("/core/install.php", (b"drupal",), "HIGH"),
    ("/install.php", (b"installation wizard", b"setup wizard", b"database password"), "HIGH"),
    ("/setup/", (b"magento", b"setup wizard"), "HIGH"),
    ("/phpmyadmin/setup/index.php", (b"phpmyadmin",), "HIGH"),
    ("/phpmyadmin/", (b"phpmyadmin",), "MEDIUM"),
    ("/pma/", (b"phpmyadmin",), "MEDIUM"),
    ("/adminer.php", (b"adminer",), "MEDIUM"),
    ("/dbadmin/", (b"adminer", b"phpmyadmin"), "MEDIUM"),
    ("/manager/html", (b"tomcat web application manager",), "MEDIUM"),
    ("/h2-console/", (b"h2 console",), "MEDIUM"),
]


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
    aggr = getattr(ctx, "aggressive_discovery", False)
    actuator = ACTUATOR + AGGR_ACTUATOR if aggr else ACTUATOR
    json_endpoints = JSON_ENDPOINTS + AGGR_JSON_ENDPOINTS if aggr else JSON_ENDPOINTS

    # 1. Spring actuator → JSON aplati en clé=valeur, bare=True.
    for path in actuator:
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

    # 2b. Debug/info supplémentaires à marqueurs forts (zone grise, GET pur).
    if aggr:
        for path, markers, sev in AGGR_DEBUG:
            try:
                r = c.fetch(ctx.root + path, follow=False)
            except FetchError:
                continue
            if r.status != 200 or not r.body:
                continue
            low = r.body[:40000].lower()
            if not any(m.lower() in low for m in markers):
                continue                      # pas le marqueur attendu : on écarte
            blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), False))
            findings.append(Finding("DEBUG_PAGE", sev, "high", "exposure",
                                    f"Endpoint de debug/info accessible : {path}", ctx.root + path))

    # 2c. Misconfigs prouvables par GET (installeurs, admin BDD, consoles).
    if aggr:
        for path, markers, sev in AGGR_MISCONFIG:
            try:
                r = c.fetch(ctx.root + path, follow=False)
            except FetchError:
                continue
            if r.status != 200 or not r.body:
                continue
            low = r.body[:20000].lower()
            if not any(m.lower() in low for m in markers):
                continue                      # pas la page attendue : on écarte
            findings.append(Finding("MISCONFIG_EXPOSED", sev, "high", "exposure",
                                    f"Interface sensible accessible : {path}", ctx.root + path))

    # 3. endpoints JSON de config.
    for path in json_endpoints:
        try:
            r = c.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status == 200 and r.body.strip():
            ctype = r.ctype.lower()
            if "json" in ctype or r.body.lstrip()[:1] in (b"{", b"["):
                blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), True))

    # 4. GraphQL (POST interrogation) : introspection si ouverte, sinon sonde de
    #    suggestions (fuite de schéma). On CAPTURE le schéma renvoyé (scanné pour
    #    secrets : valeurs par défaut, descriptions…).
    for path in GRAPHQL:
        try:
            r = c.fetch(ctx.root + path, method="POST", follow=False,
                        headers=_JSON_CT, data=_INTROSPECTION)
        except FetchError:
            continue
        if r.status == 200 and b"__schema" in r.body:
            blobs.append(Blob(ctx.root + path, r.body[:_POST_CAP].decode("utf-8", "replace"), False))
            findings.append(Finding("GRAPHQL_INTROSPECTION", "LOW", "high", "exposure",
                                    f"Introspection GraphQL activée : {path}", ctx.root + path))
        elif aggr:
            try:
                r2 = c.fetch(ctx.root + path, method="POST", follow=False,
                             headers=_JSON_CT, data=_GQL_SUGGEST)
            except FetchError:
                continue
            if r2.status in (200, 400) and r2.body and b"Did you mean" in r2.body:
                blobs.append(Blob(ctx.root + path, r2.body[:_POST_CAP].decode("utf-8", "replace"), False))
                findings.append(Finding("GRAPHQL_SUGGESTIONS", "MEDIUM", "high", "exposure",
                                        f"GraphQL : suggestions de champs actives (fuite de schéma) : {path}",
                                        ctx.root + path))

    # 4b. JSON-RPC interne exposé : énumération des méthodes (POST, aucune n'est
    #     appelée). Capture bornée de la liste renvoyée.
    if aggr:
        for path in RPC_PATHS:
            hit = None
            for probe in (_RPC_DISCOVER, _RPC_LIST):
                try:
                    r = c.fetch(ctx.root + path, method="POST", follow=False,
                                headers=_JSON_CT, data=probe)
                except FetchError:
                    continue
                if (r.status == 200 and r.body and b'"result"' in r.body and
                        (b"openrpc" in r.body or b'"methods"' in r.body
                         or b"listMethods" in r.body or b"system." in r.body)):
                    hit = r
                    break
            if hit is not None:
                blobs.append(Blob(ctx.root + path, hit.body[:_POST_CAP].decode("utf-8", "replace"), True))
                findings.append(Finding("RPC_EXPOSED", "MEDIUM", "high", "exposure",
                                        f"API JSON-RPC interne exposée (méthodes énumérables) : {path}",
                                        ctx.root + path))

    # 4c. Elasticsearch/OpenSearch ouvert : documents lisibles sans auth. On
    #     CAPTURE un échantillon borné (scanné pour secrets) ; les VALEURS n'iront
    #     qu'au canal reveal (--show-secrets), jamais dans un Finding ou un rapport.
    if aggr:
        for path in ES_PATHS:
            try:
                r = c.fetch(ctx.root + path, method="POST", follow=False,
                            headers=_JSON_CT, data=_ES_QUERY)
            except FetchError:
                continue
            if r.status == 200 and r.body and b'"hits"' in r.body and b'"_index"' in r.body:
                blobs.append(Blob(ctx.root + path, r.body[:_POST_CAP].decode("utf-8", "replace"), True))
                findings.append(Finding("DATASTORE_OPEN", "HIGH", "high", "exposure",
                                        f"Datastore ouvert (documents lisibles sans auth) : {path}",
                                        ctx.root + path))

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
