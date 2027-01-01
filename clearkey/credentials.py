"""Détection d'identifiants SMTP/SMS/API en clair (cœur repris de InfraGuard).

Trois voies, de la plus sûre à la plus large :
- FORMAT reconnu (providers.FORMATS) → confiance « high » ;
- NOM de variable + CONTEXTE voisin (user/host/port/service) → « medium » ;
- ENTROPIE de Shannon près d'un contexte mail/SMS, dans les fichiers de config
  seulement → « low » (rattrape les clés sans format fixe).

Aucune valeur n'entre dans un résultat : seule la ligne en clair ressort, et
uniquement par le canal --show-secrets.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from . import providers, secretscan

# Formats où une valeur s'écrit sans guillemets (sinon ce serait du code).
UNQUOTED_SUFFIXES = (".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml",
                     ".tfstate", ".log", ".sh", ".txt")

_VENDOR = "|".join(map(re.escape, sorted({*providers.MAIL, *providers.SMS}, key=len, reverse=True)))
_ASSIGN = re.compile(
    rf"""(?ix) (?P<key>[\w.-]*(?:password|passwd|pwd|passphrase|mot_?de_?passe|mdp|secret|token
              |api_?key|access_?key|secret_?key|(?<![a-z])pass|(?:smtp|mail)_?pass)
              |[\w.-]*(?<![a-z])(?:{_VENDOR}|sms|smtp)[\w.-]*(?:key|pass|signature))
        ["']? \s* (?:=>|:=|=|:) \s*
        (?: (?P<q>["'])(?P<quoted>[^\s"']{{4,}}|[a-z]{{4}}(?:\ [a-z]{{4}}){{3}})(?P=q)
          | (?P<bare>[^\s"'\#,;]{{4,}}) )""")
_VAGUE = re.compile(r"(?:.*\.)?(?:auth_?)?(?:pass|password|passwd|pwd|api_?key|api_?secret|token|secret)", re.I)
# Noms de variable qui « sentent » le mot de passe/secret (ex. EMAIL_HOST_PASSWORD) :
# on tente alors de rattacher au fournisseur via le contexte voisin.
_PWISH = re.compile(r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api_?key)$", re.I)
# Propriété d'objet minifiée (JS livré) : i.password, e.token… — pas un littéral
# de secret. Une VRAIE clé serait prise par son FORMAT avant d'arriver ici.
_MINIFIED_KEY = re.compile(r"(?i)^[a-z$_]\.(?:password|passwd|pwd|token|secret|api_?key)$")
# Attribut HTML data-* (data-token, data-csrf, data-api-key…) : du balisage front,
# pas un secret de config. Une VRAIE clé serait prise par son format en amont.
_DATA_ATTR = re.compile(r"(?i)^data-[\w-]+$")
# Jeton/nonce CSRF PUBLIC par conception, qui TOURNE à chaque requête : _wpnonce
# WordPress, fallbackToken de Contact Form 7, rest/ajax nonce. Embarqué dans
# chaque page livrée au navigateur — jamais un identifiant. On l'ignore.
_NONCE_KEY = re.compile(
    r"(?i)(?:^|[._-])(?:fallback_?token|_?wp_?nonce|rest_?nonce|ajax_?nonce|csrf_?token|xsrf_?token|nonce)$")
# Nom d'utilisateur « *_public » dans une URL de service (InstantSearch, ES public,
# clé de recherche front) : clé de LECTURE publique embarquée exprès, pas un mot de
# passe privé → faible gravité. « republic » etc. ne matchent pas (séparateur exigé).
_PUBLIC_USER = re.compile(r"(?i)(?:^|[._-])public$")
# Valeurs qui ne sont que des LIBELLÉS d'interface, pas des secrets (champs de
# formulaire minifiés, ex. {"singleauth_password":"Password"} dans du JS Citrix).
_UI_LABELS = {"username", "userid", "login", "logon", "signin", "submit",
              "continue", "cancel", "required", "optional", "captcha",
              "domainname", "emailaddress", "confirm", "close", "save"}
_FIELD_WORDS = {"password", "passwort", "secret", "token", "code", "pin", "otp",
                "domain", "email", "mail", "name", "account", "user"}


def _is_label_value(key: str, value: str) -> bool:
    """La valeur n'est-elle qu'un libellé de champ plutôt qu'un secret ? Les
    libellés sont capitalisés (« Password », « Username ») ; une vraie valeur
    minuscule (« hunter2 ») n'est jamais prise pour un libellé."""
    if not value or value[:1].islower():
        return False
    v = re.sub(r"[\s_-]", "", value).lower()
    if not v.isalpha():
        return False
    if v in _UI_LABELS:
        return True
    k = re.sub(r"[\s_.\-]", "", key).lower()
    return v in _FIELD_WORDS and v in k   # la valeur ne fait qu'écho au type du champ
# Indice de clé « secret » juste avant une valeur à forte entropie : sans lui, on
# prendrait un id/hash de prose JSON pour un identifiant (faux positif).
_ENTROPY_KEYHINT = re.compile(r"(?i)(pass|pwd|secret|token|api[_-]?key|credential|mailer|smtp|auth|dsn)")
# Un fournisseur SPÉCIFIQUE tiré d'une ligne VOISINE n'est retenu que si cette
# ligne porte un indice d'HÔTE/DOMAINE (smtp, ://, @, ou un TLD pointé). Sinon un
# nom de marque qui flotte dans du HTML/JS (« powered by Mailgun », import sentry)
# étiquetterait à tort un identifiant voisin. (Correctif : étiquetage par domaine.)
_PROVIDER_CONTEXT = re.compile(
    r"""(?ix) :// | @ | \bsmtp\b | \bdsn\b
        | \.[a-z]{2,24}(?=[/:?\s"'<>]|$)""")

# Clé « <produit>_api_key » : on en extrait le PRODUIT pour ne pas l'étiqueter au
# petit bonheur via un hôte mail voisin (ex. TINYMCE_API_KEY classé « SMTP »).
_API_SUFFIX = re.compile(r"(?i)[._-]?(?:api[._-]?key|api[._-]?secret|apikey|access[._-]?key)$")
_FRONT_PREFIX = re.compile(r"(?i)^(?:next_public|vite|react_app|vue_app|nuxt_public|gatsby|public)[._-]")
_GENERIC_BASE = {"", "api", "app", "auth", "access", "client", "service", "secret",
                 "private", "public", "global", "default", "key", "token", "x",
                 "my", "env", "conf", "config", "test", "dev", "prod", "staging",
                 "data", "value"}
_VENDOR_NICE = {"tinymce": "TinyMCE", "recaptcha": "reCAPTCHA", "algolia": "Algolia",
                "mapbox": "Mapbox", "segment": "Segment", "sentry": "Sentry",
                "datadog": "Datadog", "amplitude": "Amplitude", "mixpanel": "Mixpanel",
                "googlemaps": "Google Maps", "gmaps": "Google Maps", "maps": "Google Maps",
                "pusher": "Pusher", "intercom": "Intercom", "firebase": "Firebase",
                "openai": "OpenAI", "youtube": "YouTube", "giphy": "Giphy"}


def _vendor_base(key: str):
    """Produit nommé par une clé « <produit>_api_key », sinon None (générique)."""
    base = _API_SUFFIX.sub("", key)
    if base == key:                       # pas une clé d'API nommée
        return None
    base = _FRONT_PREFIX.sub("", base).strip("._-")
    base = re.split(r"[.\[\]]", base)[-1].strip("._-")  # window.TINYMCE -> TINYMCE
    low = re.sub(r"[._-]", "", base).lower()
    if not low or low in _GENERIC_BASE:
        return None
    return _VENDOR_NICE.get(low, base)
_CALL = re.compile(r"""\.login\(\s*["'][^"']+["']\s*,\s*["'](?P<pw>[^"']{4,})["']""")
_URL = re.compile(r"\b(?P<scheme>[a-z][a-z0-9+.-]*)://(?P<user>[^\s:/@\"']*):(?P<pw>[^\s/@\"']+)@", re.I)

# Bases de données : schéma d'URL de connexion → moteur.
_DB_SCHEMES = {
    "postgres": "PostgreSQL", "postgresql": "PostgreSQL", "mysql": "MySQL",
    "mariadb": "MariaDB", "mongodb": "MongoDB", "mongodb+srv": "MongoDB",
    "redis": "Redis", "rediss": "Redis", "amqp": "RabbitMQ", "amqps": "RabbitMQ",
    "mssql": "SQL Server", "sqlserver": "SQL Server", "clickhouse": "ClickHouse",
    "cockroachdb": "CockroachDB", "cassandra": "Cassandra", "couchbase": "Couchbase",
    "couchbases": "Couchbase", "oracle": "Oracle", "db2": "Db2",
}
# Nom de variable de mot de passe de base de données (ex. DB_PASSWORD, PGPASSWORD).
_DB_KEY = re.compile(
    r"(?i)(?:^|[\W_])(?:pg|postgres|postgresql|mysql|mariadb|mongo(?:db)?|redis|rabbitmq|"
    r"amqp|mssql|sqlserver|clickhouse|cockroach|cassandra|couchbase|oracle|db|database)"
    r"_?(?:password|passwd|pwd|pass)$")
# Mot de passe en paramètre d'une URL JDBC (jdbc:mysql://… ?password=… ou ;password=…).
_JDBC = re.compile(r"(?i)jdbc:(?P<engine>[a-z0-9]+):.*?[?;&](?:password|pwd)=(?P<pw>[^&;\s\"']{4,})")

# Chaînes de connexion / DSN SMTP : MAILER_DSN (Symfony), EMAIL_URL, SMTP_URL…
# Couvre les DSN « transport » (sendgrid+api://KEY@default, ses+smtp://…) ET les
# URL smtp://user:pass@host. Le fournisseur vient du schéma ou de l'hôte.
_DSN = re.compile(
    r"""(?ix)\b(?P<key>[\w.-]*(?:mailer_?dsn|email_?url|smtp_?url|mail_?url|mailer_?url|(?<![a-z])dsn))
        ["']?\s*(?:=>|:=|=|:)\s*["']?
        (?P<scheme>[a-z][a-z0-9]*(?:\+[a-z0-9]+)?)://(?P<rest>[^\s"'<>]+)""")

# Nom d'utilisateur SMTP Amazon SES = un identifiant de clé IAM (AKIA…).
_AKIA = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_LOGIN = re.compile(r"""(?ix) (?<![a-z]) (?:login|user_?name|user|identifiant|e?mail|access_key_id|account_?sid|auth_?id)
                        ["']? \s* (?:=>|:=|=|:) \s* ["']?[^\s"']""")
_PLACEHOLDER = re.compile(
    r"^(?:\$|<|%|\{\{|!|&|\*+$|x+$|(?:true|false|null|none)$)|\$\{|\{\{"
    r"|your[_-]|change[_-]?me|change[_-]?this|changethis|placeholder"
    r"|replace[_-]?me|redacted|yourdomain", re.I)

# Jetons à FORMAT fixe d'autres services, pour qu'ils soient classés correctement
# (et pas versés dans le fourre-tout « SMTP » faute de détecteur dédié).
_GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")
_SHOPIFY_SECRET = re.compile(r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b")

# Jetons front PUBLICS par conception (Shopify Storefront / Buy Button, jeton de
# panier / de checkout) : présents dans le JS livré au navigateur, donc faible
# gravité réelle. Reconnus par le NOM de la variable (pas par une valeur secrète).
_PUBLIC_FRONT = re.compile(
    r"(?i)(?:shopify[\w.]*?(?:storefront|buy_?button)"
    r"|storefront[\w.]*?token|buy_?button[\w.]*?token"
    r"|cart_?token|checkout_?token|storefront_?access_?token)")
# Noms qui désignent clairement un service NON-mail : on ne leur colle jamais
# l'étiquette « SMTP » via le contexte voisin (évite buyButtonToken -> [SMTP]).
_NONMAIL_NAME = re.compile(
    r"(?i)(shopify|storefront|buy_?button|cart|checkout|stripe|paypal|braintree|adyen|"
    r"klarna|paddle|square|algolia|segment|mapbox|recaptcha|tinymce|firebase|sentry|"
    r"pusher|intercom|amplitude|mixpanel|datadog|cloudinary|contentful|sanity|gtm)")

# Variables à préfixe public « baqué » au build : la valeur part dans le bundle livré.
_PUBLIC_PREFIX = re.compile(
    r"""(?ix)\b(?P<key>(?:NEXT_PUBLIC|VITE|REACT_APP|VUE_APP|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*)
        ["']?\s*(?:=>|:=|=|:)\s*
        ["']?(?P<val>[A-Za-z0-9+/_.=-]{16,})""")

_RULE = {"mail": ("SMTP_CREDENTIAL", "Identifiant e-mail en clair"),
         "sms": ("SMS_CREDENTIAL", "Identifiant SMS en clair"),
         "db": ("DB_CREDENTIAL", "Identifiant de base de données en clair"),
         "api": ("API_KEY_CREDENTIAL", "Clé d'API en clair")}

_HIGH_ENTROPY = re.compile(
    r"""["']([A-Za-z0-9+/_.-]{24,120})["']|[=:]\s*([A-Za-z0-9+/_.-]{24,120})(?:\s|$)""")


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _named(service: tuple[str, str], detail: str):
    rule, label = _RULE[service[0]]
    return rule, f"{label} ({service[1]}) : {detail}", service[1]


def _match(lines: list[str], i: int, bare: bool):
    """(règle, titre, confiance, fournisseur) si la ligne i contient un identifiant.
    Le titre ne reprend jamais la valeur."""
    line = lines[i]
    for pattern, kind, name in providers.FORMATS:
        if pattern.search(line):
            r, t, p = _named((kind, name), "clé reconnue à son format")
            return r, t, "high", p

    # Jetons d'autres services à format fixe (GitHub, Shopify Admin/privé) :
    # classés à leur nom propre, jamais rabattus sur « SMTP ».
    for rx, pname in ((_GITHUB_TOKEN, "GitHub"), (_SHOPIFY_SECRET, "Shopify")):
        mm = rx.search(line)
        if mm and not _PLACEHOLDER.search(mm.group(0)):
            r, t, p = _named(("api", pname), "clé reconnue à son format")
            return r, t, "high", p

    def around():
        # Préfère un fournisseur SPÉCIFIQUE (SendGrid…) au générique « SMTP ».
        # Un fournisseur spécifique tiré d'une ligne VOISINE n'est retenu que si
        # cette ligne porte un indice d'hôte/domaine (voir _PROVIDER_CONTEXT) —
        # pas un simple nom de marque cité en prose/HTML/JS. Sur la ligne courante
        # (j == i), le nom est assez proche de la clé pour être retenu tel quel.
        generic = None
        for d in range(6):
            for j in (i - d, i + d):
                if not (0 <= j < len(lines)):
                    continue
                found = providers.identify(lines[j])
                if not found:
                    continue
                if found[1] in ("SMTP", "service SMS"):
                    generic = generic or found
                elif j == i or _PROVIDER_CONTEXT.search(lines[j]):
                    return found
        return generic

    # SES : nom d'utilisateur SMTP (clé IAM AKIA…) dans un contexte mail/SES.
    ma = _AKIA.search(line)
    if ma and not _PLACEHOLDER.search(ma.group(1)) and "EXAMPLE" not in ma.group(1):
        ctx_ses = re.search(r"(?i)email-smtp| amazonaws|\bses\b|smtp", line) or \
            (around() or (None,))[0] == "mail"
        if ctx_ses:
            return ("SES_SMTP_CREDENTIAL",
                    "Identifiant SMTP Amazon SES en clair (nom d'utilisateur = clé IAM)",
                    "high", "Amazon SES")

    # Mot de passe en paramètre JDBC (jdbc:mysql://… ?password=…).
    mj = _JDBC.search(line)
    if mj and not _PLACEHOLDER.search(mj["pw"]):
        name = _DB_SCHEMES.get(mj["engine"].lower(), "base de données")
        r, t, p = _named(("db", name), "mot de passe JDBC")
        return r, t, "high", p

    # DSN / chaîne de connexion SMTP (Symfony MAILER_DSN, EMAIL_URL, SMTP_URL…).
    md = _DSN.search(line)
    if md:
        rest = md["rest"]
        userinfo = rest.split("@", 1)[0] if "@" in rest else ""
        host = rest.split("@", 1)[1] if "@" in rest else rest
        if userinfo and not _PLACEHOLDER.search(userinfo) and not secretscan.is_example(userinfo):
            transport = md["scheme"].split("+", 1)[0]
            service = providers.identify(transport) or providers.identify(host) \
                or providers.identify(md["scheme"]) or ("mail", "SMTP")
            r, t, p = _named(service, f"DSN {md['key']} ({md['scheme']}://…)")
            return r, t, "medium", p

    for m in _ASSIGN.finditer(line):
        value = m["quoted"] or (m["bare"] if bare else None)
        # JS livré : une propriété minifiée (i.password, e.token) n'est pas un
        # littéral de secret — on l'ignore (une VRAIE clé serait prise par son format).
        if not bare and _MINIFIED_KEY.match(m["key"]):
            continue
        # Attribut HTML data-* : balisage front, jamais un identifiant de config.
        if _DATA_ATTR.match(m["key"]):
            continue
        # Nonce/jeton CSRF public (WordPress, Contact Form 7…) : tourne à chaque
        # requête, public par conception — jamais un secret. On l'ignore.
        if _NONCE_KEY.search(m["key"]):
            continue
        # Valeur = simple libellé de champ (« Password », « Username ») : pas un secret.
        if value and _is_label_value(m["key"], value):
            continue
        if value and not _PLACEHOLDER.search(value) and not secretscan.is_example(value):
            service = providers.identify(m["key"])
            # Fournisseur mail/sms GÉNÉRIQUE + nom vague (« email_host_password ») :
            # on affine via le contexte voisin (EMAIL_HOST=smtp.sendgrid.net → SendGrid).
            if service and service[1] in ("SMTP", "service SMS") \
                    and (_VAGUE.fullmatch(m["key"]) or _PWISH.search(m["key"])):
                service = around() or service
            if service:
                r, t, p = _named(service, m["key"])
                return r, t, "medium", p
            # Service inconnu : classifications spécifiques AVANT tout repli.
            if _DB_KEY.search(m["key"]):
                r, t, p = _named(("db", "base de données"), m["key"])
                return r, t, "medium", p
            if re.search(r"(?i)client[_-]?secret", m["key"]):
                return "OAUTH_CLIENT_SECRET", f"Secret client OAuth en clair : {m['key']}", "medium", ""
            # Clé « <produit>_api_key » → rattachée à SON produit (pas à un hôte
            # mail voisin) : évite d'étiqueter p.ex. TINYMCE_API_KEY comme « SMTP ».
            vendor = _vendor_base(m["key"])
            if vendor is not None:
                r, t, p = _named(("api", vendor), m["key"])
                return r, t, "medium", p
            # Jeton front PUBLIC par conception (Shopify Storefront/Buy Button,
            # jeton de panier/checkout) : exposé dans le JS livré, faible gravité.
            if _PUBLIC_FRONT.search(m["key"]):
                prov = "Shopify (Storefront)" if re.search(
                    r"(?i)shopify|storefront|buy_?button", m["key"]) else ""
                return ("PUBLIC_CLIENT_TOKEN",
                        f"Jeton client public (front) : {m['key']}", "medium", prov)
            # Nom vraiment vague (api_key/token/secret/password seuls) : contexte voisin.
            # On n'applique PAS le contexte mail à un nom qui désigne un service non-mail.
            if (_VAGUE.fullmatch(m["key"]) or _PWISH.search(m["key"])) \
                    and not _NONMAIL_NAME.search(m["key"]) and (svc := around()):
                r, t, p = _named(svc, m["key"])
                return r, t, "medium", p
            return "PLAINTEXT_CREDENTIAL", f"Identifiant en clair : {m['key']}", "medium", ""
    m = _CALL.search(line)
    if m and not _PLACEHOLDER.search(m["pw"]) and (service := around()):
        r, t, p = _named(service, "login(...)")
        return r, t, "medium", p
    m = _URL.search(line)
    if m and not _PLACEHOLDER.search(m["pw"]) and not secretscan.is_example(m["pw"]):
        scheme = m["scheme"].lower()
        if scheme.startswith("smtp"):
            r, t, p = _named(("mail", "SMTP"), "mot de passe dans une URL")
            return r, t, "medium", p
        if scheme in _DB_SCHEMES:
            r, t, p = _named(("db", _DB_SCHEMES[scheme]), f"URL de connexion {scheme}://…")
            return r, t, "high", p
        # Utilisateur « *_public » : clé de lecture publique embarquée dans le front
        # (InstantSearch/ES public…), pas un mot de passe privé → faible gravité.
        if _PUBLIC_USER.search(m["user"] or ""):
            return ("PUBLIC_CLIENT_TOKEN",
                    "Clé publique dans une URL (utilisateur « *_public », lecture seule)",
                    "low", "")
        return "PLAINTEXT_CREDENTIAL", "Mot de passe en clair dans une URL", "medium", ""
    # Variable à préfixe public baqué au build (livrée au navigateur).
    m = _PUBLIC_PREFIX.search(line)
    if m and not _PLACEHOLDER.search(m["val"]) \
            and any(c.isdigit() for c in m["val"]) and any(c.isalpha() for c in m["val"]):
        service = providers.identify(m["key"])
        if service:
            r, t, p = _named(service, f"variable publique {m['key']}")
            return r, t, "medium", p
        return ("PUBLIC_ENV_KEY",
                f"Variable à préfixe public exposée (livrée au client) : {m['key']}",
                "low", "")
    # Dernier recours (config seulement) : valeur à forte entropie DONT la clé
    # voisine évoque un secret — sinon on prend un id/hash de prose JSON pour une clé.
    if bare and (service := around()):
        for m in _HIGH_ENTROPY.finditer(line):
            val = m.group(1) or m.group(2)
            before = line[max(0, m.start() - 48):m.start()]
            if val and not _PLACEHOLDER.search(val) and _shannon(val) >= 4.0 \
                    and _ENTROPY_KEYHINT.search(before):
                r, t, p = _named(service, "valeur à forte entropie")
                return r, t, "low", p
    return None


# --- Contexte voisin (pour --show-secrets) -----------------------------------
CONTEXT_WINDOW = 4
_CONTEXT_RX = re.compile(
    r"(user|login|logon|host|server|serveur|smtp|imap|pop3|port|"
    r"from|sender|reply|e-?mail|mail|account|compte|domain|domaine|"
    r"identifiant|utilisateur|h[oô]te|exp[eé]diteur)", re.I)


def _context_lines(lines: list[str], i: int) -> list[str]:
    out = []
    lo, hi = max(0, i - CONTEXT_WINDOW), min(len(lines), i + CONTEXT_WINDOW + 1)
    for j in range(lo, hi):
        if j == i:
            continue
        ln = lines[j].strip()
        if ln and len(ln) <= 400 and ("=" in ln or ":" in ln) and _CONTEXT_RX.search(ln):
            out.append(ln)
    return out


MAX_SCAN_LINE = 200_000   # on ne scanne que le début d'une ligne géante (minifié)


def scan_text_lines(text: str, bare: bool = False) -> list[tuple]:
    """(règle, titre, confiance, fournisseur, LIGNE, contexte) par identifiant."""
    lines = [ln if len(ln) <= MAX_SCAN_LINE else ln[:MAX_SCAN_LINE] for ln in text.splitlines()]
    out = []
    for i in range(len(lines)):
        if hit := _match(lines, i, bare):
            rule, title, conf, prov = hit
            out.append((rule, title, conf, prov, lines[i].strip(), _context_lines(lines, i)))
    return out


def count(text: str, bare: bool = False) -> int:
    return len(scan_text_lines(text, bare=bare))
