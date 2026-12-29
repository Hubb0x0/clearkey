"""Mode --pages enrichi : --follow-assets + --probe-host rapatrient la puissance
du scan profond (JS/source maps/chemins sensibles/dumps d'env), 1× par hôte."""
from clearkey import bulk
from clearkey.http import Resp
from clearkey.scan import Options


class FakeClient:
    """Sert des réponses selon le chemin ; 404 par défaut (baseline propre)."""
    def __init__(self, routes):
        self.routes = routes
        self.hits = []

    def fetch(self, url, follow=True):
        self.hits.append(url)
        for suffix, (status, body, ctype) in self.routes.items():
            if url.endswith(suffix):
                return Resp(status, {"Content-Type": ctype}, body, url)
        return Resp(404, {"Content-Type": "text/html"}, b"Not Found", url)


SMTP = b"MAIL_HOST=smtp.exemple.com\nMAIL_USERNAME=bot@exemple.com\nMAIL_PASSWORD=Sup3rSecretMail\n"


def _opts(**kw):
    o = Options.fast(delay=0.0)
    for k, v in kw.items():
        setattr(o, k, v)
    return o


def test_probe_host_trouve_un_env_expose():
    # La liste ne contient QUE la home ; le .env est découvert par le sondage.
    routes = {
        "exemple.com/": (200, b"<html>rien ici</html>", "text/html"),
        "/.env": (200, SMTP, "text/plain"),
    }
    cli = FakeClient(routes)
    f, e = bulk._host_enrich(cli, "https://exemple.com/", _opts(probe_host=True), None)
    rules = {x.rule for x in f}
    assert any("SMTP" in r or "CREDENTIAL" in r for r in rules), rules
    assert any(u.endswith("/.env") for u in cli.hits)        # il a bien sondé /.env


def test_sans_enrichissement_rien_de_sonde():
    cli = FakeClient({"exemple.com/": (200, b"<html></html>", "text/html")})
    f, e = bulk._host_enrich(cli, "https://exemple.com/", _opts(), None)
    assert not any(u.endswith("/.env") for u in cli.hits)    # aucun sondage sans flag


def test_enrich_enabled_flag():
    assert bulk._enrich_enabled(_opts(probe_host=True))
    assert bulk._enrich_enabled(_opts(follow_assets=True))
    assert not bulk._enrich_enabled(_opts())


def test_scan_pages_integre_le_sondage_une_fois_par_hote():
    routes = {
        "exemple.com/page1": (200, b"<html>p1</html>", "text/html"),
        "exemple.com/page2": (200, b"<html>p2</html>", "text/html"),
        "/.env": (200, SMTP, "text/plain"),
    }
    shared = FakeClient(routes)
    urls = ["https://exemple.com/page1", "https://exemple.com/page2"]
    findings, errors, _ = bulk.scan_pages(
        urls, _opts(probe_host=True, workers=1), client_factory=lambda: shared)
    assert any("SMTP" in f.rule or "CREDENTIAL" in f.rule for f in findings)
    # /.env sondé UNE seule fois pour l'hôte, pas une fois par page
    assert sum(1 for u in shared.hits if u.endswith("/.env")) == 1
