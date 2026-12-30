import json

from clearkey.sources import (Ctx, archive, buckets, endpoints, exposure, files,
                              fingerprint, pages)
from tests.conftest import FakeResp


def _ctx(client, home=None, **kw):
    opts = dict(root="https://ex.test", base_url="https://ex.test/", home=home, client=client)
    opts.update(kw)
    return Ctx(**opts)


# --- pages : HTML + JS + source map ------------------------------------------
def test_pages_collects_html_js_and_sourcemap(make_client):
    html = (b'<html><script src="/app.js"></script>'
            b'<script>window.__ENV__={API="x"}</script></html>')
    js = b'var a=1;//# sourceMappingURL=/app.js.map'
    smap = json.dumps({"sourcesContent": ["const KEY='in-original-source'"]}).encode()

    def route(url, method):
        if url.endswith("/app.js.map"):
            return FakeResp(body=smap, ctype="application/json")
        if url.endswith("/app.js"):
            return FakeResp(body=js, ctype="application/javascript")
        return None

    client = make_client(route)
    home = FakeResp(body=html, url="https://ex.test/")
    blobs, f, e = pages.collect(_ctx(client, home=home, deep=False))
    srcs = [b.source for b in blobs]
    assert "https://ex.test/" in srcs
    assert any(s.endswith("/app.js") for s in srcs)
    assert any("app.js.map" in s for s in srcs)
    # le contenu d'origine de la source map est bien récupéré…
    assert any("in-original-source" in b.text for b in blobs if "map" in b.source)
    # …et scanné comme du CODE (bare=False), pas comme de la config
    assert all(not b.bare for b in blobs if "map" in b.source)


# --- files : fichier de config + mutations -----------------------------------
def test_files_flags_exposed_env_and_scans_it(make_client):
    def route(url, method):
        if url.endswith("/.env"):
            return FakeResp(body=b"MAIL_PASSWORD=secret123\nMAIL_HOST=smtp.sendgrid.net",
                            ctype="text/plain")
        return None

    client = make_client(route)
    blobs, findings, e = files.collect(_ctx(client, mutations=False))
    assert any(f.rule == "EXPOSED_FILE" for f in findings)
    assert any(b.source.endswith("/.env") and b.bare for b in blobs)


def test_files_mutations_gated(make_client):
    seen = []

    def route(url, method):
        seen.append(url)
        return None

    client = make_client(route)
    files.collect(_ctx(client, mutations=False))
    assert not any(u.endswith("/config.php.swp") for u in seen)  # mutation pure
    seen.clear()
    files.collect(_ctx(client, mutations=True))
    assert any(u.endswith("/config.php.swp") for u in seen)


# --- files : soft-404 / SPA ne doit pas faire passer l'accueil pour un fichier --
def test_files_soft404_html_not_flagged(make_client):
    spa = b'<!doctype html><html><body>api=1 secret=2 password=3 key=4</body></html>'

    def route(url, method):
        return FakeResp(body=spa, ctype="text/html")   # 200 + page d'app pour TOUT chemin

    _, findings, _ = files.collect(_ctx(make_client(route), mutations=False))
    assert not any(f.rule == "EXPOSED_FILE" for f in findings)


# --- files : zone grise « max » — gating + clé PEM ---------------------------
def test_aggressive_discovery_gated(make_client):
    def route(url, method):
        return None

    c_off = make_client(route)
    files.collect(_ctx(c_off, mutations=False))
    c_on = make_client(route)
    files.collect(_ctx(c_on, mutations=False, aggressive_discovery=True))
    assert not any("/id_rsa" in u for (u, _m) in c_off.calls)         # OFF : pas sondé
    assert any(u.endswith("/.ssh/id_rsa") for (u, _m) in c_on.calls)   # ON : sondé
    assert len(c_on.calls) > len(c_off.calls) + 40                     # bien plus de chemins


def test_aggressive_pem_key_flagged(make_client):
    pem = b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"

    def route(url, method):
        return FakeResp(body=pem, ctype="text/plain") if url.endswith("/id_rsa") else None

    _, findings, _ = files.collect(_ctx(make_client(route), mutations=False, aggressive_discovery=True))
    assert any(f.rule == "EXPOSED_FILE" and f.source.endswith("/id_rsa") for f in findings)


# --- files : wordlist externe (--wordlist) -----------------------------------
def test_wordlist_paths_probed(make_client):
    def route(url, method):
        return None

    c = make_client(route)
    files.collect(_ctx(c, mutations=False, wordlist_paths=("/custom-secret.conf", "/weird.bak")))
    urls = [u for (u, _m) in c.calls]
    assert any(u.endswith("/custom-secret.conf") for u in urls)
    assert any(u.endswith("/weird.bak") for u in urls)


# --- endpoints : APIs POST (interrogation pure, avec capture) ----------------
def test_graphql_introspection_captured(make_client):
    schema = b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}'

    def route(url, method):
        if url.endswith("/graphql") and method == "POST":
            return FakeResp(body=schema, ctype="application/json")
        return None

    b, f, _ = endpoints.collect(_ctx(make_client(route)))
    assert any(x.rule == "GRAPHQL_INTROSPECTION" for x in f)
    assert any("/graphql" in bl.source and "__schema" in bl.text for bl in b)   # capturé


def test_graphql_suggestions_fallback(make_client):
    body = b'{"errors":[{"message":"Cannot query field zzz. Did you mean password?"}]}'

    def route(url, method):
        if url.endswith("/graphql") and method == "POST":
            return FakeResp(body=body, ctype="application/json")
        return None

    _, f, _ = endpoints.collect(_ctx(make_client(route), aggressive_discovery=True))
    assert any(x.rule == "GRAPHQL_SUGGESTIONS" for x in f)


def test_rpc_discovery_captured(make_client):
    body = b'{"jsonrpc":"2.0","id":1,"result":{"openrpc":"1.2.6","methods":[{"name":"admin_peers"}]}}'

    def route(url, method):
        if url.endswith("/rpc") and method == "POST":
            return FakeResp(body=body, ctype="application/json")
        return None

    b, f, _ = endpoints.collect(_ctx(make_client(route), aggressive_discovery=True))
    assert any(x.rule == "RPC_EXPOSED" and x.source.endswith("/rpc") for x in f)
    assert any("openrpc" in bl.text for bl in b)


def test_datastore_open_captured(make_client):
    body = (b'{"took":1,"hits":{"total":{"value":1},'
            b'"hits":[{"_index":"logs","_source":{"smtp_password":"x"}}]}}')

    def route(url, method):
        if url.endswith("/_search") and method == "POST":
            return FakeResp(body=body, ctype="application/json")
        return None

    b, f, _ = endpoints.collect(_ctx(make_client(route), aggressive_discovery=True))
    assert any(x.rule == "DATASTORE_OPEN" for x in f)
    assert any("_index" in bl.text for bl in b)            # capturé → scannable


def test_post_apis_gated_off(make_client):
    def route(url, method):
        return FakeResp(body=b'{"hits":{"hits":[]},"_index":"x","result":"openrpc"}',
                        ctype="application/json")

    c = make_client(route)
    endpoints.collect(_ctx(c))                              # agressif OFF
    called = [u for (u, _m) in c.calls]
    assert not any(u.endswith("/_search") for u in called)
    assert not any(u.endswith("/rpc") for u in called)


# --- endpoints : niveau A étendu (misconfig prouvable par GET) ---------------
def test_misconfig_installer_flagged(make_client):
    def route(url, method):
        if url.endswith("/wp-admin/install.php"):
            return FakeResp(body=b"<html><title>WordPress &rsaquo; Installation</title></html>")
        return None

    _, f, _ = endpoints.collect(_ctx(make_client(route), aggressive_discovery=True))
    assert any(x.rule == "MISCONFIG_EXPOSED" and "install.php" in x.source for x in f)


def test_misconfig_gated_off(make_client):
    def route(url, method):
        if url.endswith("/wp-admin/install.php"):
            return FakeResp(body=b"<html>WordPress Installation</html>")
        return None

    c = make_client(route)
    endpoints.collect(_ctx(c))                       # agressif OFF
    assert not any("/wp-admin/install.php" in u for (u, _m) in c.calls)


def test_misconfig_soft404_not_flagged(make_client):
    def route(url, method):                          # page d'app sans marqueur
        return FakeResp(body=b"<html><body>home</body></html>")

    _, f, _ = endpoints.collect(_ctx(make_client(route), aggressive_discovery=True))
    assert not any(x.rule == "MISCONFIG_EXPOSED" for x in f)


# --- fingerprint : niveau B (version divulguée, non confirmé) ----------------
def test_fingerprint_generator_meta(make_client):
    home = FakeResp(body=b'<meta name="generator" content="WordPress 6.2.1" />',
                    url="https://ex.test/")
    _, f, _ = fingerprint.collect(_ctx(make_client(lambda u, m: None), home=home))
    assert any(x.rule == "VERSION_DISCLOSURE" and "WordPress 6.2.1" in x.title for x in f)
    assert all(x.severity == "LOW" for x in f)


def test_fingerprint_server_header(make_client):
    home = FakeResp(body=b"<html></html>", url="https://ex.test/",
                    headers={"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"})
    _, f, _ = fingerprint.collect(_ctx(make_client(lambda u, m: None), home=home))
    titles = " ".join(x.title for x in f)
    assert "Apache 2.4.41" in titles and "PHP 7.4.3" in titles


def test_fingerprint_readme_gated(make_client):
    def route(url, method):
        if url.endswith("/readme.html"):
            return FakeResp(body=b"<h1>WordPress</h1> Version 5.8.1")
        return None

    c_off = make_client(route)
    fingerprint.collect(_ctx(c_off, home=FakeResp(body=b"", url="https://ex.test/")))
    assert not any("/readme.html" in u for (u, _m) in c_off.calls)   # OFF : non sondé
    c_on = make_client(route)
    _, f, _ = fingerprint.collect(_ctx(c_on, home=FakeResp(body=b"", url="https://ex.test/"),
                                        aggressive_discovery=True))
    assert any("WordPress 5.8.1" in x.title for x in f)              # ON : remonté


# --- files : nouveaux chemins haute-signal (compte de service GCP, .pgpass) --
def test_files_flags_gcp_service_account(make_client):
    sa = (b'{"type":"service_account","client_email":"x@y.iam.gserviceaccount.com",'
          b'"private_key":"-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----"}')

    def route(url, method):
        return FakeResp(body=sa, ctype="application/json") if url.endswith("/credentials.json") else None

    blobs, findings, e = files.collect(_ctx(make_client(route), mutations=False))
    assert any(f.rule == "EXPOSED_FILE" and f.source.endswith("/credentials.json") for f in findings)
    assert any("private_key" in b.text for b in blobs)


def test_files_flags_pgpass(make_client):
    body = b"db.example.com:5432:appdb:appuser:S3cr3tPg!\n*:*:*:root:rootpw\n"

    def route(url, method):
        return FakeResp(body=body, ctype="text/plain") if url.endswith("/.pgpass") else None

    _, findings, _ = files.collect(_ctx(make_client(route), mutations=False))
    assert any(f.source.endswith("/.pgpass") for f in findings)


# --- endpoints : actuator aplati, valeurs masquées écartées ------------------
def test_actuator_flattened(make_client):
    env = {"propertySources": [{"properties": {
        "spring.mail.password": {"value": "Zx7Qk2Vb9Lm4Rt8Wp"},
        "spring.mail.host": {"value": "smtp.sendgrid.net"}}}]}

    def route(url, method):
        if url.endswith("/actuator/env"):
            return FakeResp(body=json.dumps(env).encode(), ctype="application/json")
        return None

    blobs, findings, e = endpoints.collect(_ctx(make_client(route)))
    assert any(f.rule == "ACTUATOR_EXPOSED" for f in findings)
    text = "\n".join(b.text for b in blobs)
    assert "spring.mail.password=" in text and "spring.mail.host=" in text


def test_graphql_introspection_detected(make_client):
    def route(url, method):
        if url.endswith("/graphql") and method == "POST":
            return FakeResp(body=b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}',
                            ctype="application/json")
        return None

    _, findings, _ = endpoints.collect(_ctx(make_client(route)))
    assert any(f.rule == "GRAPHQL_INTROSPECTION" for f in findings)


# --- exposure : listing + .git -----------------------------------------------
def test_dir_listing_and_fetch(make_client):
    listing = b"<title>Index of /backup/</title><a href='prod.env'>prod.env</a>"

    def route(url, method):
        if url.endswith("/backup/"):
            return FakeResp(body=listing)
        if url.endswith("/backup/prod.env"):
            return FakeResp(body=b"SMTP_PASSWORD=abc12345", ctype="text/plain")
        return None

    blobs, findings, e = exposure.collect(_ctx(make_client(route)))
    assert any(f.rule == "DIR_LISTING" for f in findings)
    assert any(b.source.endswith("/backup/prod.env") for b in blobs)


def test_git_exposed(make_client):
    def route(url, method):
        if url.endswith("/.git/config"):
            return FakeResp(body=b"[core]\n[remote \"origin\"]\n\turl=https://u:p@github.com/x/y",
                            ctype="text/plain")
        return None

    blobs, findings, e = exposure.collect(_ctx(make_client(route)))
    assert any(f.rule == "GIT_EXPOSED" for f in findings)
    assert any(b.source.endswith("/.git/config") for b in blobs)


# --- archive : wayback CDX + fallback ----------------------------------------
def test_wayback_prefix_then_exact(make_client):
    cdx = json.dumps([["urlkey", "timestamp", "original"],
                      ["x", "20200101000000", "http://ex.test/"]]).encode()

    def route(url, method):
        if "cdx" in url and "ex.test*" in url:
            return FakeResp(body=b"[]", ctype="application/json")        # préfixe vide
        if "cdx" in url:
            return FakeResp(body=cdx, ctype="application/json")          # exact
        if "id_/http://ex.test/" in url:
            return FakeResp(body=b"SENDGRID_KEY=SG.xxx", ctype="text/html")
        return None

    blobs, f, e = archive.collect(_ctx(make_client(route), do_wayback=True, max_snapshots=5))
    assert any("ex.test" in b.source for b in blobs)


def test_wayback_off():
    assert archive.collect(_ctx(None, do_wayback=False)) == ([], [], [])


# --- buckets -----------------------------------------------------------------
def test_bucket_listable_and_object_fetch(make_client):
    xml = (b"<ListBucketResult><Key>config/prod.env</Key><Key>logo.png</Key></ListBucketResult>")

    def route(url, method):
        if url.startswith("https://ex.s3.amazonaws.com/") and url.endswith("/"):
            return FakeResp(body=xml, ctype="application/xml")
        if url.endswith("config/prod.env"):
            return FakeResp(body=b"MAILGUN_PASSWORD=secret", ctype="text/plain")
        return None

    blobs, findings, e = buckets.collect(_ctx(make_client(route), do_buckets=True))
    assert any(f.rule == "BUCKET_LISTABLE" for f in findings)
    assert any(b.source.endswith("config/prod.env") for b in blobs)


def test_bucket_candidates():
    names = buckets.candidates("fructo.app")
    assert "fructo" in names and "fructo-backup" in names
