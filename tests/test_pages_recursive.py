"""Récolte récursive : .js.map deviné (sans commentaire) + routes /api/… suivies."""
import json

from clearkey import detect
from clearkey.http import Resp
from clearkey.sources import Ctx, pages

_SG = "SG.0aB1cD2eF3gH4iJ5kL6mN.oP8qR9sT0uV1wX2yZ3aB4cD5eF6gH7iJ8kL9mN0oPq"


class Fake:
    def __init__(self, routes):
        self.routes = routes
        self.hits = []

    def fetch(self, url, follow=True):
        path = url.split("ex.test", 1)[-1] or "/"
        self.hits.append(path)
        v = self.routes.get(path)
        if v is None:
            return Resp(404, {"Content-Type": "text/html"}, b"no", url)
        body, ctype = v
        return Resp(200, {"Content-Type": ctype}, body, url)


def test_js_map_devine_et_route_api_suivie():
    home = b'<html><script src="/app.js"></script></html>'
    appjs = b'fetch("/api/config");var x=1;'                 # PAS de sourceMappingURL
    appmap = json.dumps({"sourcesContent": [f"const K='{_SG}';"]}).encode()
    apicfg = json.dumps({"MAIL_HOST": "smtp.ex.com",
                         "SENDGRID_API_KEY": _SG}).encode()
    routes = {
        "/": (home, "text/html"),
        "/app.js": (appjs, "application/javascript"),
        "/app.js.map": (appmap, "application/json"),         # deviné (js + .map)
        "/api/config": (apicfg, "application/json"),          # route extraite du JS
    }
    cli = Fake(routes)
    ctx = Ctx(root="https://ex.test", base_url="https://ex.test/",
              home=Resp(200, {"Content-Type": "text/html"}, home, "https://ex.test/"),
              client=cli, deep=False)
    blobs, findings, errors = pages.collect(ctx)

    assert "/app.js.map" in cli.hits                          # a deviné le source map
    assert "/api/config" in cli.hits                          # a suivi la route /api
    found = []
    for b in blobs:
        found += detect.scan_blob(b, None)
    rules = [f.rule for f in found]
    assert any("SENDGRID" in r or "SECRET" in r or "CREDENTIAL" in r for r in rules), rules
