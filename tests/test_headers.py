"""Scan des en-têtes de réponse : des secrets passent par Set-Cookie,
X-Api-Key, Authorization renvoyé… et échappaient au scan (qui ne regardait que
le corps). On vérifie qu'ils sont vus, et que les en-têtes de bruit sont ignorés."""
from clearkey import bulk, calibrate, detect
from tests.conftest import FakeResp

# Valeurs variées : un token « aaaa… » serait écarté par le garde-fou anti-répétition.
COOKIE = "s3ss10nAbc123Def456Ghi789Jkl012Mno"
# Fragmenté pour ne jamais écrire un littéral de clé d'un seul tenant (sinon la
# protection anti-secrets de GitHub bloque le push) ; la valeur est reconstruite.
STRIPE = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"


def test_headers_session_cookie_detected():
    r = FakeResp(headers={"Set-Cookie": "sessionid=" + COOKIE})
    assert "SESSION_TOKEN" in {f.rule for f in detect.scan_headers(r, "https://x.test/")}


def test_headers_api_key_format_detected():
    r = FakeResp(headers={"X-Api-Key": STRIPE})
    assert any(f.provider == "Stripe" or f.rule == "STRIPE_SECRET"
               for f in detect.scan_headers(r, "https://x.test/"))


def test_headers_noise_ignored():
    # En-têtes de transport/cache → aucun finding.
    r = FakeResp(headers={"Server": "nginx/1.25", "Cache-Control": "no-store",
                          "X-Frame-Options": "DENY"})
    assert detect.scan_headers(r, "https://x.test/") == []


def test_scan_page_includes_header_findings(make_client):
    def route(url, method):
        if "clearkey" in url:                       # sondes de calibration
            return FakeResp(status=404, body=b"no", url=url)
        return FakeResp(body=b"<html>ok</html>", headers={"X-Api-Key": STRIPE}, url=url)

    c = make_client(route)
    soft = calibrate.calibrate(c, "https://x.test")
    f, e = bulk._scan_page(c, "https://x.test/page", None, soft=soft)
    assert any(getattr(x, "provider", None) == "Stripe" or x.rule == "STRIPE_SECRET" for x in f)
