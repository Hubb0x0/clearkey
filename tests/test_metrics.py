"""Chantier #3 — corpus de référence étiqueté + mesure précision/rappel.

Chaque cas porte une étiquette : soit la règle qu'il DOIT déclencher (vrai
positif attendu), soit `None` (leurre : il ne doit RIEN déclencher). On mesure
précision et rappel à chaque exécution et on impose un plancher : toute
régression (un vrai secret manqué, ou un leurre qui passe) fait échouer la CI.

Les littéraux de clés sont reconstruits à l'exécution par concaténation : la
valeur complète n'apparaît jamais d'un seul tenant en source (protection
anti-secrets). Ajouter un faux positif constaté = ajouter un leurre ici.
"""
from clearkey.detect import scan_blob
from clearkey.sources import Blob

# Jetons réalistes mais factices, assemblés en morceaux.
_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"          # 36 car.
_SLACK = "xoxb-" + "0a9b8c7d6e-ABCDEFGHIJklmnop"
_ANT = "sk-ant-" + "api03-AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSs"  # >=40 car.
_HF = "hf_" + "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQq"             # 34 car.
_AWS = "AKIA" + "QRSTUVWXYZABCDPQ"                             # 16 car.
_STRIPE_LIVE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
_GLPAT = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"                     # 20 car.
_SG = "SG." + "abcdefghijKLMNOPqrstuvWXYZ"
_BASIC = "Authorization: Basic " + "YWxhZGRpbjpvcGVuc2VzYW1l"

# Valeurs d'exemple connues (doivent être écartées).
_EX_STRIPE_TEST = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
_EX_AWS = "AKIA" + "IOSFODNN7EXAMPLE"

# (nom, source, texte, bare, règle attendue | None pour un leurre)
CASES = [
    # --- vrais positifs (doivent être détectés) --------------------------------
    ("aws",        "conf.env", "AWS_ACCESS_KEY_ID=" + _AWS, True, "AWS_ACCESS_KEY"),
    ("stripe_live","conf.env", "STRIPE_KEY=" + _STRIPE_LIVE, True, "STRIPE_SECRET"),
    ("github",     "app.js",   "const t = '" + _GH + "'", False, "GITHUB_TOKEN"),
    ("slack",      "app.js",   "const s = '" + _SLACK + "'", False, "SLACK_TOKEN"),
    ("anthropic",  "conf.env", "ANTHROPIC_API_KEY=" + _ANT, True, "ANTHROPIC_KEY"),
    ("hf",         "conf.env", "HF_TOKEN=" + _HF, True, "HUGGINGFACE_TOKEN"),
    ("gitlab",     "conf.env", "GITLAB_TOKEN=" + _GLPAT, True, "GITLAB_PAT"),
    ("basic",      "resp.txt", _BASIC, False, "BASIC_AUTH"),
    ("sendgrid",   "conf.env", "SENDGRID_API_KEY=" + _SG, True, "SMTP_CREDENTIAL"),
    ("smtp",       "conf.env", "MAIL_PASSWORD=Sup3rSecretPw\nMAIL_HOST=smtp.sendgrid.net",
     True, "SMTP_CREDENTIAL"),
    ("db",         "conf.env", "DATABASE_URL=postgres://dbadmin:Str0ngPw@db.internal:5432/app",
     True, "DB_CREDENTIAL"),
    ("tinymce",    "page.html", "window.TINYMCE_API_KEY = 'qa7k2p9mz3z8r4t6w1';", False,
     "API_KEY_CREDENTIAL"),

    # --- leurres (ne doivent RIEN déclencher) ----------------------------------
    ("ph_your",    "conf.env", "API_KEY=YOUR_API_KEY_HERE", True, None),
    ("ph_angle",   "conf.env", "DB_PASSWORD=<set-me>", True, None),
    ("ph_token",   "conf.env", "TOKEN=<replace-me>", True, None),
    ("ex_stripe",  "conf.env", "STRIPE=" + _EX_STRIPE_TEST, True, None),
    ("ex_aws",     "conf.env", "AWS_ACCESS_KEY_ID=" + _EX_AWS, True, None),
    ("ex_email",   "conf.env", "ADMIN_EMAIL=john.doe@example.com", True, None),
    ("prose",      "readme.md", "Welcome to our homepage, set your password in the panel.",
     False, None),
    ("placeholder","conf.env", "SECRET_KEY=changeme-please", True, None),
]


def _rules(case):
    _, src, text, bare, _ = case
    return {f.rule for f in scan_blob(Blob(src, text, bare))}


def _measure():
    tp = fn = fp = 0
    missed, spurious = [], []
    for case in CASES:
        name, _, _, _, expect = case
        rules = _rules(case)
        if expect is not None:
            if expect in rules:
                tp += 1
            else:
                fn += 1
                missed.append((name, expect, sorted(rules)))
        else:
            if rules:
                fp += 1
                spurious.append((name, sorted(rules)))
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return precision, recall, missed, spurious


def test_precision_and_recall_floor():
    precision, recall, missed, spurious = _measure()
    msg = (f"précision={precision:.3f} rappel={recall:.3f} "
           f"| manqués={missed} | faux positifs={spurious}")
    # Planchers de non-régression : un vrai secret manqué ou un leurre qui passe
    # fait chuter l'un des deux sous le seuil et casse la CI.
    assert recall >= 0.95, msg
    assert precision >= 0.95, msg


def test_corpus_has_both_classes():
    pos = [c for c in CASES if c[4] is not None]
    neg = [c for c in CASES if c[4] is None]
    assert len(pos) >= 10 and len(neg) >= 6
