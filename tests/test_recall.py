"""BLOC 1 — RECALL : déobfuscation, DSN/Django/Nodemailer, SES ;
plus le filtrage des exemples (2c, implémenté côté credentials/secretscan)."""
import base64

from clearkey import deobfuscate
from clearkey.detect import scan_blob
from clearkey.sources import Blob

# jeton SendGrid assemblé (pas de littéral complet en source)
SG = "SG." + "AbCdEfGh12345678" + "." + "ZzYyXxWw0011223344556677889900aabbccdd"


def test_1a_base64_hidden_key_is_recovered_high():
    enc = base64.b64encode(SG.encode()).decode()
    f = scan_blob(Blob("app.js", f'var k="{enc}";', False))
    assert any(x.confidence == "high" for x in f)      # format reconnu après décodage
    assert all(SG not in x.title for x in f)            # la valeur ne fuit pas


def test_1a_js_string_concat_reassembled():
    line = 'var k = "SG."+"AbCdEfGh12345678"+".ZzYyXxWw0011223344556677889900aabbccdd";'
    assert any(x.confidence == "high" for x in scan_blob(Blob("a.js", line, False)))


def test_1a_fromcharcode_reassembled():
    codes = ",".join(str(ord(c)) for c in SG)
    f = scan_blob(Blob("a.js", f"var k=String.fromCharCode({codes});", False))
    assert any(x.confidence == "high" for x in f)


def test_1a_expand_is_bounded_on_garbage():
    noise = "\n".join("x" + "A1B2C3D4E5F6G7H8" * 3 for _ in range(5000))
    assert isinstance(deobfuscate.expand(noise), list)   # termine vite, ne lève pas


def test_1b_symfony_mailer_dsn():
    f = scan_blob(Blob("x.env", "MAILER_DSN=sendgrid+api://realtoken1234567890@default", True))
    assert any(x.rule == "SMTP_CREDENTIAL" and x.provider == "SendGrid" for x in f)


def test_1b_smtp_url_with_password():
    f = scan_blob(Blob("x.env", "SMTP_URL=smtp://user:S3cretPwdValue12@smtp.mailgun.org:587", True))
    assert any(x.rule == "SMTP_CREDENTIAL" for x in f)


def test_1b_django_block_tied_to_provider():
    txt = ('EMAIL_HOST = "smtp.sendgrid.net"\n'
           'EMAIL_HOST_USER = "apikey"\n'
           'EMAIL_HOST_PASSWORD = "Zx7Qk2Vb9Lm4Rt8Wp1Yc6Nd"')
    f = scan_blob(Blob("settings.py", txt, False))
    assert any(x.rule == "SMTP_CREDENTIAL" and x.provider == "SendGrid" for x in f)


def test_1b_nodemailer_auth_object():
    js = ('nodemailer.createTransport({host:"smtp.mailgun.org",'
          'auth:{user:"postmaster",pass:"Sup3rSecretValue99"}})')
    f = scan_blob(Blob("m.js", js, False))
    assert any(x.rule == "SMTP_CREDENTIAL" and x.provider == "Mailgun" for x in f)


def test_1c_ses_smtp_username():
    txt = ("AWS_SES_SMTP_USER=AKIAABCDEFGH12345678\n"
           "SMTP_HOST=email-smtp.us-east-1.amazonaws.com")
    f = scan_blob(Blob("c.env", txt, True))
    assert any(x.rule == "SES_SMTP_CREDENTIAL" and x.provider == "Amazon SES" for x in f)


def test_1c_ses_example_key_not_flagged():
    f = scan_blob(Blob("c.env", "USER=AKIAIOSFODNN7EXAMPLE\nSMTP_HOST=email-smtp.amazonaws.com", True))
    assert not any(x.rule == "SES_SMTP_CREDENTIAL" for x in f)


def test_2c_example_keys_not_flagged():
    stripe_doc = "STRIPE=sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"   # littéral fragmenté
    assert scan_blob(Blob("e.env", stripe_doc, True)) == []
    assert scan_blob(Blob("e.env", "FROM=noreply@example.com\nMAIL_PASSWORD=hello@test.com", True)) == []
    # mais une vraie clé live passe
    assert any(x.rule == "STRIPE_SECRET"
               for x in scan_blob(Blob("e.env", "S=sk_live_9XyZabc123Def456Ghi789", True)))
