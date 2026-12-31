"""Clé privée PEM : détectée dans n'importe quel texte (pas seulement à /.ssh/)
et classée CRITICAL — c'est le secret le plus grave qui soit."""
from clearkey import detect, secretscan
from clearkey.sources import Blob


def test_pem_in_js_is_critical():
    # Clé privée embarquée dans un bundle JS (bare=False) → repérée et CRITICAL.
    js = 'var k = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEssecret...\\n-----END-----";'
    f = detect.scan_blob(Blob("https://x.test/app.js", js, False))
    pk = [x for x in f if x.rule == "PRIVATE_KEY"]
    assert pk and pk[0].severity == "CRITICAL"


def test_pem_encrypted_variant_detected():
    hits = secretscan.scan_lines("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert any(r == "PRIVATE_KEY" and sev == "CRITICAL" for r, sev, *_ in hits)
