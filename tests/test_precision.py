"""BLOC 2 — précision : scopes des clés vivantes + nouveaux validateurs (mockés)."""
from clearkey import validate

SG = "SG." + "AbCdEfGh12345678" + "." + "ZzYyXxWw0011223344556677889900aabbccdd"


class _R:
    def __init__(self, status, headers=None, body=""):
        self.status, self.headers, self.body = status, headers or {}, body


def test_2a_sendgrid_scope_full_access():
    def get(url, headers):
        if "sendgrid.com/v3/scopes" in url:
            return _R(200, body='{"scopes":["mail.send","user.account","billing.read"]}')
        return _R(200)
    found, _ = validate.check_reveals([("app.js", f'k="{SG}"', [])], get=get)
    f = next(x for x in found if x.provider == "SendGrid")
    assert f.status == "active" and f.scope == "full access" and "full access" in f.title


def test_2a_sendgrid_scope_send_only():
    def get(url, headers):
        return _R(200, body='{"scopes":["mail.send","sender_verification_eligible"]}')
    found, _ = validate.check_reveals([("app.js", f'k="{SG}"', [])], get=get)
    assert next(x for x in found if x.provider == "SendGrid").scope == "envoi seul"


def test_2a_github_scopes_from_header():
    tok = "ghp_" + "A" * 36
    found, _ = validate.check_reveals([("c.env", f"GH={tok}", [])],
                                      get=lambda u, h: _R(200, headers={"x-oauth-scopes": "repo, admin:org"}))
    assert "repo" in next(x for x in found if x.provider == "GitHub").scope


def test_2a_stripe_mode_live():
    key = "sk_live_" + "9XyZabc123Def456Ghi789"
    found, _ = validate.check_reveals([("c.env", f"S={key}", [])], get=lambda u, h: _R(200))
    assert next(x for x in found if x.provider == "Stripe").scope == "mode live"


def test_2b_new_validators_active_and_inactive():
    cases = {
        "Postmark": "PC-" + "a" * 40,
        "Brevo": "xkeysib-" + "0" * 64 + "-" + "a" * 16,
        "SparkPost": "sparkpost_key=" + "b" * 40,
        "Mailchimp": "c" * 32 + "-us5",
        "Mailjet": "mailjet " + "d" * 32 + " secret " + "e" * 32,
    }
    for provider, line in cases.items():
        act, _ = validate.check_reveals([("s", line, [])], get=lambda u, h: _R(200))
        assert any(x.provider == provider and x.status == "active" for x in act), provider
        ina, _ = validate.check_reveals([("s", line, [])], get=lambda u, h: _R(401))
        assert any(x.provider == provider and x.status == "inactive" for x in ina), provider


def test_2b_backward_compatible_check_line_three_tuple():
    out = validate.check_line(f'k="{SG}"', get=lambda u, h: 200)   # ancien getter (int)
    assert all(len(t) == 3 for t in out)
    assert any(n == "SendGrid" and s == "active" for n, _m, s in out)
