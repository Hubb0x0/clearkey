"""Correctifs de classement : jetons publics (Shopify front), GitHub, non-débordement SMTP."""
from clearkey import credentials, detect
from clearkey.sources import Blob

_GH = "ghp_" + "a" * 36
_SHPAT = "shpat_" + "0" * 32


def _rules(text, bare=False):
    return [(r, prov) for (r, t, c, prov, l, ctx) in
            credentials.scan_text_lines(text, bare=bare)]


def test_github_token_classe_github_pas_smtp():
    # token GitHub JUSTE à côté d'un hôte SMTP : doit rester GitHub, pas SendGrid/SMTP
    text = f"EMAIL_HOST=smtp.sendgrid.net\nGITHUB_TOKEN={_GH}\n"
    rules = _rules(text, bare=True)
    assert ("API_KEY_CREDENTIAL", "GitHub") in rules
    assert not any(p in ("SMTP", "SendGrid") for (_, p) in rules)


def test_shopify_admin_secret_reste_haut():
    text = f"SHOPIFY_ADMIN_TOKEN={_SHPAT}\n"
    rules = _rules(text, bare=True)
    assert ("API_KEY_CREDENTIAL", "Shopify") in rules


def test_shopify_storefront_token_est_public_low():
    text = 'window.SHOPIFY_STOREFRONT_TOKEN = "abcdef0123456789abcdef0123456789";'
    rules = _rules(text)                       # bare=False (JS)
    assert any(r == "PUBLIC_CLIENT_TOKEN" for (r, _) in rules)
    fs = detect.scan_blob(Blob("http://x/app.js", text, False))
    pub = [f for f in fs if f.rule == "PUBLIC_CLIENT_TOKEN"]
    assert pub and all(f.severity == "LOW" for f in pub)
    assert pub[0].provider == "Shopify (Storefront)"


def test_buybutton_et_cart_token_publics():
    for name in ("buyButtonToken", "cartToken", "checkoutToken"):
        text = f'{name}: "abcdef0123456789abcdef0123456789"'
        rules = _rules(text)
        assert any(r == "PUBLIC_CLIENT_TOKEN" for (r, _) in rules), name
        assert not any(p in ("SMTP", "SendGrid") for (_, p) in rules), name


def test_token_non_mail_pres_dun_hote_smtp_pas_etiquete_smtp():
    # un jeton de produit non-mail voisin d'un hôte SMTP ne doit pas devenir « SMTP »
    text = ('EMAIL_HOST = smtp.sendgrid.net\n'
            'stripePublishableToken = "aabbccddeeff00112233445566778899"\n')
    rules = _rules(text, bare=True)
    assert not any(p in ("SMTP", "SendGrid") for (_, p) in rules)
