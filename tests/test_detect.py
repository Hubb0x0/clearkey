from clearkey import credentials, secretscan
from clearkey.detect import scan_blob
from clearkey.sources import Blob

# un vrai jeton Stripe live assemblé en morceaux (pas de littéral complet en source)
STRIPE = "sk_live_" + "4eC39Hq" + "LyjWDarjtT1zdp7dc"


def _rules(findings):
    return {f.rule for f in findings}


def test_format_match_is_high_confidence():
    f = scan_blob(Blob("x.js", f'key="{STRIPE}"', False))
    assert any(x.rule == "STRIPE_SECRET" and x.confidence == "high" for x in f)
    assert all(STRIPE not in x.title for x in f)  # la valeur ne fuit pas


def test_name_plus_context_medium():
    txt = "MAIL_HOST=smtp.sendgrid.net\nMAIL_PASSWORD=Zx7Qk2Vb9Lm4Rt8Wp1Yc6Nd"
    f = scan_blob(Blob("app.env", txt, True))
    assert any(x.rule == "SMTP_CREDENTIAL" and x.confidence == "medium" for x in f)


def test_public_prefix_without_vendor_is_low():
    # nom sans mot « secret » (sinon capté en PLAINTEXT), valeur clé-ish
    f = scan_blob(Blob("main.js", 'VITE_ANALYTICS_ID="Ab12Cd34Ef56Gh78Ij90"', False))
    assert any(x.rule == "PUBLIC_ENV_KEY" and x.severity == "LOW" for x in f)


def test_entropy_only_in_config_not_in_pages():
    txt = "POSTMARK_HOST=smtp.postmarkapp.com\nTOKEN=Zx7Qk2Vb9Lm4Rt8Wp1Yc6Nd3Fg5Hj0Ss"
    assert any(x.confidence == "low" or x.rule.endswith("CREDENTIAL")
               for x in scan_blob(Blob("c.env", txt, True)))
    # même texte traité comme page livrée (bare=False) : pas d'entropie
    page = "mail = contact\nhash = Zx7Qk2Vb9Lm4Rt8Wp1Yc6Nd3Fg5Hj0Ss"
    assert scan_blob(Blob("p.html", page, False)) == []


def test_placeholders_filtered():
    assert secretscan.scan_lines('aws="AKIAIOSFODNN7EXAMPLE"') == []
    assert scan_blob(Blob("x.env", 'SENDGRID_PASSWORD=<your-key-here>', True)) == []


def test_minified_property_not_flagged():
    # JS livré : propriété minifiée i.password n'est pas un identifiant (faux positif)
    page = 'var r="resend";t.email=a;i.password="zzzzzzzzzzzzyyyyyyyy";'
    assert scan_blob(Blob("chunk.js", page, False)) == []


def test_prose_entropy_not_flagged():
    # prose JSON : un id/hash à forte entropie près du mot « emails » n'est pas un secret
    blob = '{"text":"reply to all support and general emails",' \
           '"id":"aGVsbG9Xb3JsZEhpZ2hFbnRyb3B5VmFsdWUxMjM0"}'
    assert scan_blob(Blob("api.json", blob, True)) == []


def test_entropy_with_secret_key_still_flagged():
    # même valeur mais clé « secret » voisine → toujours détectée (recall préservé)
    blob = 'mailer = yes\nmail_api_secret = "aGVsbG9Xb3JsZEhpZ2hFbnRyb3B5VmFsdWUxMjM0"'
    assert any(x.rule.endswith("CREDENTIAL") for x in scan_blob(Blob("c.env", blob, True)))


def test_high_value_formats():
    r = _rules(scan_blob(Blob("b.js",
        "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----", False)))
    assert "PRIVATE_KEY" in r


def test_reveal_channel_collects_line_but_findings_do_not():
    reveal = []
    txt = "SENDGRID_PASSWORD=RealLookingValue12345"
    findings = scan_blob(Blob("s.env", txt, True), reveal=reveal)
    assert reveal and "RealLookingValue12345" in reveal[0][1]
    assert all("RealLookingValue12345" not in f.title for f in findings)


def test_laravel_app_key_et_razorpay():
    """Couverture des env Laravel (APP_KEY) et paiement (Razorpay)."""
    from clearkey import detect
    from clearkey.sources import Blob
    env = ("APP_KEY=base64:kR7vWqZ2mB9pLxN4tG6hJsD8cF3yA5uE0iO7wQ2nMx=\n"
           "RAZORPAY_KEY=rzp_live_Hq7Zk2Wp9Lm4Nx\n"
           "RAZORPAY_TEST=rzp_test_Zb3Yx8Qw1Rt6Uv\n")
    rules = {f.rule for f in detect.scan_blob(Blob("https://x/.env", env, True), [])}
    assert "LARAVEL_APP_KEY" in rules
    assert "RAZORPAY_LIVE" in rules
    assert "RAZORPAY_TEST" in rules
