"""Corpus de régression : jeu figé de cas étiquetés « vrai secret » vs « propre »
(familles de faux positifs corrigées au fil des rapports). Rend l'affinage
MESURABLE et empêche qu'un correctif futur ne réintroduise un FP, ni ne casse une
vraie détection.

Littéraux sensibles FRAGMENTÉS (concaténés à l'exécution) pour ne jamais écrire un
jeton d'un seul tenant dans les sources (protection anti-secrets du dépôt)."""
from clearkey import detect
from clearkey.sources import Blob

# Jetons reconstruits à l'exécution — jamais contigus dans le fichier.
_SG = "SG." + "A" * 22 + "." + "B" * 40                       # format SendGrid
_PEM = "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIBad\n-----END RSA PRIVATE" + " KEY-----"

# (nom, texte, bare, attendu) — attendu : "find" = un vrai secret ; "clean" = rien.
CASES = [
    # --- VRAIS POSITIFS (doivent être détectés) ---
    ("smtp_env",      'MAIL_PASSWORD=S0meR3alPassw0rdX',                       True,  "find"),
    ("db_url",        'DATABASE_URL=postgres://app:S3cretDbPass@db.internal:5432/app', True, "find"),
    ("oauth_secret",  'client_secret = "a93Kd0zQw8ehL2mN4pR7"',               True,  "find"),
    ("sendgrid_fmt",  f'SMTP_KEY={_SG}',                                       True,  "find"),
    ("pem_key",       _PEM,                                                    True,  "find"),
    # --- FAUX POSITIFS (doivent rester propres) ---
    ("data_attr",     '<div data-token="aGVsbG8gd29ybGQxMjM0NTY3OA">ok</div>', False, "clean"),
    ("ui_label",      '{"singleauth_password":"Password","username":"Username"}', False, "clean"),
    ("minified_key",  'a.token="x9Kd0zQw8ehL2mN4pR7q"',                        False, "clean"),
    ("placeholder",   'API_KEY=your-api-key-here',                            True,  "clean"),
    ("example_val",   'SMTP_PASSWORD="changeme"',                             True,  "clean"),
    ("weather_temp",  'const temperature = 21.4; // weather widget',          False, "clean"),
    ("wpcf7_nonce",   'var wpcf7={"fallbackToken":"NHwxNzk4ODEz.abcDEF123456","formId":4};', False, "clean"),
    ("wp_nonce",      '{"_wpnonce":"a1b2c3d4e5f6a7b8"}',                       False, "clean"),
]


def _has_secret(text, bare):
    return any(f.category == "secret" for f in detect.scan_blob(Blob("x", text, bare)))


def test_regression_corpus():
    failures = []
    for name, text, bare, expect in CASES:
        got = _has_secret(text, bare)
        if expect == "find" and not got:
            failures.append(f"{name}: attendu un secret, rien détecté")
        if expect == "clean" and got:
            failures.append(f"{name}: faux positif (secret détecté sur un cas propre)")
    assert not failures, "régressions:\n  " + "\n  ".join(failures)
