"""Backoff adaptatif par hôte : un hôte qui coupe (WAF/anti-flood) est ralenti et retenté."""
from clearkey import bulk
from clearkey.http import FetchError, Resp

_SG = "SG.0aB1cD2eF3gH4iJ5kL6mN.oP8qR9sT0uV1wX2yZ3aB4cD5eF6gH7iJ8kL9mN0oPq"


class Flaky:
    """Coupe la connexion `resets` fois (WinError 10054) puis répond 200."""
    def __init__(self, resets):
        self.resets = resets
        self.calls = 0

    def fetch(self, url, follow=True):
        self.calls += 1
        if self.calls <= self.resets:
            raise FetchError("[WinError 10054] connexion existante a dû être fermée par l'hôte distant")
        return Resp(200, {}, f"SENDGRID_API_KEY={_SG}".encode(), url)


def _fast(monkeypatch):
    monkeypatch.setattr(bulk, "_RESET_BACKOFF", (0.0, 0.0, 0.0))
    monkeypatch.setattr(bulk.time, "sleep", lambda s: None)


def test_backoff_retente_et_recupere_apres_reset(monkeypatch):
    _fast(monkeypatch)
    c = Flaky(resets=2)                       # 2 coupures puis succès
    thr = bulk._Throttle()
    f, e = bulk._scan_page_resilient(c, "http://x/app.js", None, thr)
    assert c.calls == 3                       # 1 échec + 1 retry échec + 1 succès
    assert f and not e                        # findings récupérés, plus d'erreur
    assert thr.delay > 0                      # l'hôte est désormais ralenti


def test_backoff_abandonne_si_toujours_coupe(monkeypatch):
    _fast(monkeypatch)
    c = Flaky(resets=99)
    thr = bulk._Throttle()
    f, e = bulk._scan_page_resilient(c, "http://x/", None, thr)
    assert not f and e                        # toujours coupé -> erreur remontée
    assert thr.delay >= 2.0                   # hôte fortement ralenti
    assert c.calls == 4                       # 1 + 3 tentatives de backoff


def test_hote_sain_jamais_ralenti(monkeypatch):
    _fast(monkeypatch)
    c = Flaky(resets=0)
    thr = bulk._Throttle()
    f, e = bulk._scan_page_resilient(c, "http://x/app.js", None, thr)
    assert f and not e and c.calls == 1 and thr.delay == 0.0


def test_erreur_non_reset_pas_de_backoff(monkeypatch):
    _fast(monkeypatch)

    class Timeout:
        calls = 0
        def fetch(self, url, follow=True):
            Timeout.calls += 1
            raise FetchError("timed out")
    c = Timeout()
    thr = bulk._Throttle()
    f, e = bulk._scan_page_resilient(c, "http://x/", None, thr)
    assert e and c.calls == 1 and thr.delay == 0.0   # pas de backoff sur un timeout
