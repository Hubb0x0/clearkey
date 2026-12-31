"""Carte de reconnaissance : inventaire structuré, SANS valeur de secret."""
from clearkey.model import Finding
from clearkey.reconmap import ReconMap
from tests.conftest import FakeResp


def test_observe_records_url_status_type_length():
    rm = ReconMap()
    rm.observe(FakeResp(status=200, body=b"hello", ctype="text/html", url="https://x.test/a"))
    d = rm.to_dict()
    assert d["summary"]["urls_seen"] == 1
    assert d["summary"]["hosts"] == 1
    row = d["urls"][0]
    assert row["status"] == 200 and row["type"] == "text/html" and row["length"] == 5


def test_cookie_value_never_leaks():
    secret = "SESSIONtok3nAbc123Def456Ghi789Jkl"
    rm = ReconMap()
    rm.observe(FakeResp(url="https://x.test/",
                        headers={"Set-Cookie": f"sessionid={secret}; HttpOnly; Secure; SameSite=Lax"}))
    assert secret not in rm.to_json()          # invariant : la valeur ne sort JAMAIS
    h = rm.to_dict()["headers"]["https://x.test/"]
    assert h["Set-Cookie"] == ["sessionid [HttpOnly, Secure, SameSite=Lax]"]


def test_www_authenticate_scheme_only():
    rm = ReconMap()
    rm.observe(FakeResp(url="https://x.test/",
                        headers={"WWW-Authenticate": 'Basic realm="zone-protegee"'}))
    assert rm.to_dict()["headers"]["https://x.test/"]["WWW-Authenticate"] == "Basic"


def test_tech_and_cors_headers_kept():
    rm = ReconMap()
    rm.observe(FakeResp(url="https://x.test/",
                        headers={"Server": "nginx/1.25", "X-Powered-By": "PHP/8.2",
                                 "Access-Control-Allow-Origin": "*",
                                 "Content-Security-Policy": "default-src 'self'"}))
    h = rm.to_dict()["headers"]["https://x.test/"]
    assert h["Server"] == "nginx/1.25"
    assert h["X-Powered-By"] == "PHP/8.2"
    assert h["Access-Control-Allow-Origin"] == "*"
    assert h["Content-Security-Policy"] == "present"   # présence seule


def test_finalize_groups_by_category_and_rule():
    findings = [
        Finding("STRIPE_SECRET", "CRITICAL", "high", "secret", "Clé Stripe", "https://x.test/a", "Stripe"),
        Finding("EXPOSED_FILE", "HIGH", "high", "exposure", "Fichier exposé", "https://x.test/.env"),
    ]
    rm = ReconMap()
    rm.finalize(findings)
    d = rm.to_dict()
    assert d["summary"]["findings"] == 2 and d["summary"]["secrets"] == 1
    assert "STRIPE_SECRET" in d["findings"]["secret"]
    assert "EXPOSED_FILE" in d["findings"]["exposure"]
