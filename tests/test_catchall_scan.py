"""Bout en bout : un hôte catch-all (200 + accueil pour TOUT chemin) avec un nonce
qui tourne ne doit produire AUCUN flot de faux positifs. Reproduit le bug réel
(142 « secrets » = 1 page passe-partout répétée) et verrouille le garde-fou
central + la calibration soft-404 robuste au jeton tournant."""
import itertools

from clearkey.scan import Options, scan_url
from tests.conftest import FakeHttp, FakeResp

_ctr = itertools.count()
PAGE = ('<!DOCTYPE html><html><head><title>Accueil</title></head><body>'
        '<script>var wpcf7={{"fallbackToken":"NHwx{n}ODEzfDE3OTk0MTgyMTZ8ZTdi","formId":4}};'
        'var s={{"searchUrl":"https://x:realLookingPass987654@es.test:443"}};'
        '</script><p>Bienvenue</p></body></html>')


def _catchall(url, method):
    # 200 + même page pour TOUT chemin, nonce différent à chaque appel.
    return FakeResp(200, PAGE.format(n=next(_ctr)), "text/html", url)


def test_catchall_rotating_produces_no_flood():
    opts = Options(deep=False, mutations=True, do_wayback=False, do_buckets=False)
    findings, _errors = scan_url("http://catchall.test/", FakeHttp(_catchall), opts)
    rules = [f.rule for f in findings]
    # le flot venait de PLAINTEXT_CREDENTIAL répété sur chaque chemin deviné
    assert "PLAINTEXT_CREDENTIAL" not in rules
    assert not any("fallbackToken" in (f.title or "") for f in findings)
    # et surtout : pas de findings en masse (la page passe-partout est écartée)
    secrets = [f for f in findings if f.category == "secret"]
    assert len(secrets) == 0
