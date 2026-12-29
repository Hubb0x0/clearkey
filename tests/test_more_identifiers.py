"""Nouveaux types d'identifiants : bases de données, basic-auth/cookies,
OAuth, et formats de clés additionnels (mockés, zéro réseau).

Les jetons à préfixe « reconnaissable » sont assemblés par concaténation : aucun
littéral de clé complet n'apparaît en source (protection anti-secrets)."""
from clearkey import secretscan
from clearkey.detect import scan_blob
from clearkey.sources import Blob


def _f(n: int) -> str:
    """n caractères alphanumériques variés (jamais 6 identiques de suite)."""
    base = "aB3dE5gH7jK9mN1pQ2sT4vW6xYz0"
    return (base * (n // len(base) + 1))[:n]


def _rules(txt, bare=True):
    return {x.rule for x in scan_blob(Blob("x", txt, bare))}


# --- A : bases de données ----------------------------------------------------
def test_db_postgres_url():
    f = scan_blob(Blob("x.env", "DATABASE_URL=postgres://admin:S3cretDbPass@db.internal:5432/app", True))
    assert any(x.rule == "DB_CREDENTIAL" and x.provider == "PostgreSQL" for x in f)


def test_db_mongodb_srv_url():
    f = scan_blob(Blob("x.env", "MONGO=mongodb+srv://u:S3cretM0ngo@cluster0.mongodb.net/db", True))
    assert any(x.rule == "DB_CREDENTIAL" and x.provider == "MongoDB" for x in f)


def test_db_redis_url_without_user():
    f = scan_blob(Blob("x.env", "REDIS_URL=redis://:S3cretRedisPw@cache.internal:6379/0", True))
    assert any(x.rule == "DB_CREDENTIAL" and x.provider == "Redis" for x in f)


def test_db_jdbc_password_param():
    f = scan_blob(Blob("app.properties",
                       "spring.datasource.url=jdbc:mysql://localhost:3306/app?user=root&password=S3cretJdbcPw", True))
    assert any(x.rule == "DB_CREDENTIAL" and x.provider == "MySQL" for x in f)


def test_db_password_by_name():
    f = scan_blob(Blob("x.env", "POSTGRES_PASSWORD=Zx7Qk2Vb9Lm4Rt8Wp1Yc6Nd", True))
    assert any(x.rule == "DB_CREDENTIAL" for x in f)


# --- B : basic-auth & cookies de session ------------------------------------
def test_basic_auth_header():
    # base64("user:password123") = dXNlcjpwYXNzd29yZDEyMw==
    f = scan_blob(Blob("app.js", 'headers={"Authorization":"Basic dXNlcjpwYXNzd29yZDEyMw=="}', False))
    assert any(x.rule == "BASIC_AUTH" for x in f)


def test_bearer_token_header_not_jwt():
    f = scan_blob(Blob("app.js", f'Authorization: Bearer {_f(32)}', False))
    assert any(x.rule == "BEARER_TOKEN" for x in f)


def test_session_cookie_token():
    f = scan_blob(Blob("resp.txt", f"Set-Cookie: sessionid={_f(28)}; HttpOnly", True))
    hits = [x for x in f if x.rule == "SESSION_TOKEN"]
    assert hits and hits[0].severity == "LOW"


# --- C : OAuth ---------------------------------------------------------------
def test_google_oauth_client_secret_format():
    token = "GOCSPX" + "-" + _f(28)          # littéral fragmenté
    assert "GOOGLE_OAUTH_SECRET" in _rules(f"GOOGLE_SECRET={token}")


def test_oauth_client_secret_by_name():
    f = scan_blob(Blob("app.js", 'client_secret: "Zx7Qk2Vb9Lm4Rt8Wp1Yc6Nd"', False))
    assert any(x.rule == "OAUTH_CLIENT_SECRET" for x in f)


# --- D : formats de clés additionnels ---------------------------------------
def test_more_key_formats():
    cases = {
        "DISCORD_BOT_TOKEN": "M" + _f(24) + "." + "Bcdefg" + "." + _f(30),
        "TELEGRAM_BOT_TOKEN": "859203471" + ":AA" + _f(33),
        "HUGGINGFACE_TOKEN": "hf_" + _f(34),
        "DATABRICKS_TOKEN": "dapi" + "0a1b2c3d4e5f6071829304a5b6c7d8e9",
        "DOPPLER_TOKEN": "dp.pt." + _f(40),
        "LINEAR_TOKEN": "lin_api_" + _f(40),
        "NOTION_TOKEN": "ntn_" + _f(40),
        "GRAFANA_TOKEN": "glc_" + _f(32),
        "PYPI_TOKEN": "pypi-" + "AgEIcHlwaS5vcmc" + _f(50),
    }
    for rule, token in cases.items():
        assert rule in _rules(f"KEY={token}"), rule


def test_fake_tokens_still_filtered():
    # placeholders et exemples restent écartés (valeur toute en « x » = gabarit)
    assert secretscan.scan_lines("token=GOCSPX-" + "x" * 24) == []


# --- classification : clé produit ≠ SMTP, et titre propre -------------------
def test_vendor_api_key_not_mislabeled_smtp_and_clean_title():
    txt = ('var cfg = {\n'
           '  mailHost: "smtp.example.net",\n'            # contexte mail voisin
           '  TINYMCE_API_KEY: "qa7k2p9mz3z8r4t6w1"\n'    # ne doit PAS devenir SMTP
           '};')
    f = scan_blob(Blob("https://site.example/app.js", txt, False))
    hits = [x for x in f if "TINYMCE_API_KEY" in x.title]
    assert hits, "clé TinyMCE non détectée"
    h = hits[0]
    assert h.rule == "API_KEY_CREDENTIAL" and h.provider == "TinyMCE"
    assert h.rule != "SMTP_CREDENTIAL"
    assert h.severity == "LOW"  # clé publique par conception → faible gravité
    # titre propre : il ne contient jamais l'URL/emplacement (champ séparé)
    assert "https://site.example/app.js" not in h.title
    assert all(f2.source not in f2.title for f2 in f)


def test_vendor_key_with_object_prefix_maps_to_product():
    # window.TINYMCE_API_KEY : le préfixe objet ne doit pas masquer le produit
    f = scan_blob(Blob("https://s/app.js", 'window.TINYMCE_API_KEY="qa7k2p9mz3z8r4";', False))
    hits = [x for x in f if x.rule == "API_KEY_CREDENTIAL"]
    assert hits and hits[0].provider == "TinyMCE" and hits[0].severity == "LOW"
