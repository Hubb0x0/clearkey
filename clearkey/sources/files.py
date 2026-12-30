"""Fichiers de config à chemin devinable et leurs sauvegardes/mutations.

Chaque chemin a une signature de contenu : un 200 ne suffit pas, le corps doit
ressembler au fichier attendu (évite les sites qui renvoient 200 pour tout).
Un fichier confirmé → un Finding EXPOSED_FILE + un blob (bare=True) pour que les
détecteurs y cherchent les identifiants.
"""
from __future__ import annotations

from ..model import Finding
from ..http import FetchError
from . import Blob, Ctx


def _sig(*needles):
    low = [n.lower().encode() for n in needles]
    return lambda body, ctype: any(n in body.lower() for n in low)


def _binary(magic):
    return lambda body, ctype: body.startswith(magic)


def _not_html(body, ctype):
    return "html" not in ctype.lower() and bool(body.strip())


def _pgpass(body, ctype):
    """.pgpass : lignes host:port:db:user:password (>= 4 deux-points)."""
    if "html" in ctype.lower():
        return False
    return any(ln.count(b":") >= 4 for ln in body.splitlines()[:50])


ENV = _sig("=")
PHP = _sig("<?php", "password", "db_pass", "define(")

# path -> (sévérité, signature de contenu)
PATHS = {
    # dotenv + variantes
    "/.env": ("CRITICAL", _sig("=\n", "secret", "password", "key=", "api", "=")),
    "/.env.local": ("CRITICAL", ENV), "/.env.prod": ("CRITICAL", ENV),
    "/.env.production": ("CRITICAL", ENV), "/.env.dev": ("CRITICAL", ENV),
    "/.env.development": ("CRITICAL", ENV), "/.env.staging": ("CRITICAL", ENV),
    "/.env.bak": ("CRITICAL", ENV), "/.env.save": ("CRITICAL", ENV),
    "/.env.old": ("CRITICAL", ENV), "/.env.backup": ("CRITICAL", ENV),
    "/.env.production.local": ("CRITICAL", ENV), "/.env.local.php": ("CRITICAL", ENV),
    "/.env.example": ("LOW", ENV),
    # Laravel / PHP
    "/config/mail.php": ("HIGH", _sig("<?php", "mailer", "password", "host")),
    "/config/services.php": ("HIGH", _sig("<?php", "secret", "key", "token")),
    "/storage/logs/laravel.log": ("HIGH", _sig("stack trace", "exception", "smtp", "mailer")),
    "/config.php.bak": ("CRITICAL", PHP), "/config.php~": ("CRITICAL", PHP),
    # Spring
    "/application.yml": ("HIGH", _sig("spring", "password", "datasource", "mail")),
    "/application.yaml": ("HIGH", _sig("spring", "password", "mail")),
    "/application.properties": ("HIGH", _sig("spring.", "password", "mail")),
    "/application-prod.yml": ("HIGH", _sig("spring", "password", "mail")),
    "/application-prod.properties": ("HIGH", _sig("spring.", "password", "mail")),
    "/config/application.yml": ("HIGH", _sig("spring", "password", "mail")),
    # Rails
    "/config/secrets.yml": ("CRITICAL", _sig("secret_key_base", "password", "smtp")),
    "/config/credentials.yml.enc": ("MEDIUM", _not_html),
    "/config/master.key": ("CRITICAL", lambda b, c: _not_html(b, c) and 24 <= len(b.strip()) <= 64),
    # Node
    "/config/default.json": ("MEDIUM", _sig("password", "smtp", "secret", "api")),
    "/config/production.json": ("HIGH", _sig("password", "smtp", "secret", "api")),
    "/ecosystem.config.js": ("HIGH", _sig("module.exports", "env", "password")),
    # .NET
    "/appsettings.json": ("MEDIUM", _sig("connectionstrings", "smtp", "password", "key")),
    "/appsettings.Production.json": ("HIGH", _sig("connectionstrings", "smtp", "password")),
    "/web.config": ("MEDIUM", _sig("<configuration", "connectionstring", "appsettings")),
    # WordPress
    "/wp-config.php.bak": ("CRITICAL", _sig("db_password", "<?php")),
    "/wp-config.php~": ("CRITICAL", _sig("db_password", "<?php")),
    "/wp-config.php.save": ("CRITICAL", _sig("db_password", "<?php")),
    "/wp-config.old": ("CRITICAL", _sig("db_password", "<?php")),
    "/wp-config.php.1": ("CRITICAL", _sig("db_password", "<?php")),
    "/wp-config.txt": ("CRITICAL", _sig("db_password", "<?php")),
    # docker / IaC / state
    "/docker-compose.yml": ("MEDIUM", _sig("services:")),
    "/docker-compose.override.yml": ("MEDIUM", _sig("services:")),
    "/terraform.tfstate": ("CRITICAL", _sig('"terraform_version"', '"resources"', "password", "secret")),
    "/terraform.tfstate.backup": ("CRITICAL", _sig('"terraform_version"', '"resources"')),
    # CI / plateformes
    "/.gitlab-ci.yml": ("MEDIUM", _sig("stages", "script", "smtp", "password", "token")),
    "/.circleci/config.yml": ("MEDIUM", _sig("version:", "jobs", "password", "token")),
    "/Jenkinsfile": ("MEDIUM", _sig("pipeline", "stage", "credentials", "password")),
    "/.travis.yml": ("LOW", _sig("language:", "script", "secure")),
    "/.github/workflows/ci.yml": ("MEDIUM", _sig("jobs:", "steps:", "secrets.", "run:")),
    "/.github/workflows/deploy.yml": ("MEDIUM", _sig("jobs:", "steps:", "secrets.", "run:")),
    "/.github/workflows/main.yml": ("MEDIUM", _sig("jobs:", "steps:", "run:")),
    "/netlify.toml": ("LOW", _sig("[build]", "command", "environment")),
    "/vercel.json": ("LOW", _sig("builds", "routes", "env", "rewrites")),
    # k8s / Helm
    "/values.yaml": ("MEDIUM", _sig("image:", "password", "smtp", "secret")),
    "/values-prod.yaml": ("MEDIUM", _sig("image:", "password", "secret")),
    # clés SSH / outils
    "/.aws/credentials": ("CRITICAL", _sig("aws_secret_access_key", "aws_access_key_id")),
    "/.npmrc": ("HIGH", _sig("_authtoken", "_auth", "registry")),
    "/.netrc": ("HIGH", _sig("password")),
    "/.htpasswd": ("HIGH", _sig(":$", ":{")),
    "/sftp-config.json": ("CRITICAL", _sig("password", "\"host\"", "\"user\"")),
    "/.vscode/sftp.json": ("CRITICAL", _sig("password", "\"host\"", "\"username\"")),
    # endpoints JSON de config souvent ouverts
    "/config.json": ("MEDIUM", _sig("password", "smtp", "secret", "api", "key")),
    "/config.js": ("MEDIUM", _sig("password", "smtp", "secret", "api", "key")),
    "/assets/config.js": ("MEDIUM", _sig("password", "smtp", "secret", "api", "key")),
    "/env.js": ("MEDIUM", _sig("password", "smtp", "secret", "api", "key")),
    # comptes de service cloud (clés privées en clair)
    "/credentials.json": ("CRITICAL", _sig("private_key", "service_account", "client_email")),
    "/service-account.json": ("CRITICAL", _sig("private_key", "service_account")),
    "/gcp-key.json": ("CRITICAL", _sig("private_key", "service_account")),
    "/firebase-adminsdk.json": ("CRITICAL", _sig("private_key", "service_account")),
    # identifiants de base de données
    "/config/database.yml": ("HIGH", _sig("adapter", "password", "username")),
    "/database.yml": ("HIGH", _sig("adapter", "password", "username")),
    "/.pgpass": ("CRITICAL", _pgpass),
    "/.my.cnf": ("HIGH", _sig("[client]", "password")),
    # identifiants cloud / outils
    "/.aws/config": ("MEDIUM", _sig("[profile", "region", "role_arn")),
    "/.s3cfg": ("CRITICAL", _sig("access_key", "secret_key")),
    "/.boto": ("HIGH", _sig("aws_access_key_id", "gs_secret_access_key")),
    "/.docker/config.json": ("HIGH", _sig("\"auths\"", "auth")),
    "/.dockercfg": ("HIGH", _sig("auth", "https://")),
    "/wrangler.toml": ("MEDIUM", _sig("account_id", "[vars]")),
    # Symfony / Drupal
    "/config/parameters.yml": ("HIGH", _sig("parameters:", "password", "secret", "mailer")),
    "/app/config/parameters.yml": ("HIGH", _sig("parameters:", "password", "secret")),
    "/sites/default/settings.php": ("CRITICAL", _sig("<?php", "database", "password")),
    # dotenv : variantes supplémentaires
    "/.env.live": ("CRITICAL", ENV), "/.env.test": ("CRITICAL", ENV),
    "/.env.docker": ("CRITICAL", ENV), "/.env.vault": ("MEDIUM", ENV),
    # divers haute-signal
    "/secrets.json": ("HIGH", _sig("password", "secret", "key", "token", "smtp")),
    "/secrets.yaml": ("HIGH", _sig("password", "secret", "smtp", "token")),
    "/sendgrid.env": ("CRITICAL", ENV),
    "/mail.ini": ("HIGH", _sig("password", "smtp", "host")),
    "/phpunit.xml": ("MEDIUM", _sig("database_url", "password", "env name")),
}

# Bases à décliner en sauvegardes/temporaires (item 8).
MUTATION_BASES = [
    "/config.php", "/wp-config.php", "/configuration.php", "/settings.php",
    "/config.inc.php", "/database.php", "/.env", "/settings.py", "/config.py",
    "/application.properties", "/application.yml", "/web.config", "/config.json",
    "/database.yml", "/parameters.yml", "/secrets.json", "/appsettings.json",
]
MUTATION_SUFFIXES = ["~", ".bak", ".old", ".orig", ".save", ".swp", ".tmp", ".dist", "-bak", ".1", ".2"]
_MARKERS = _sig("<?php", "password", "passwd", "secret", "api_key", "apikey",
                "db_", "smtp", "mail", "define(", "env(", "connectionstring",
                "datasource", "token", "aws", "=")


def mutation_paths() -> list[str]:
    return [b + s for b in MUTATION_BASES for s in MUTATION_SUFFIXES if (b + s) not in PATHS]


def collect(ctx: Ctx):
    findings, errors, blobs = [], [], []
    probes = list(PATHS.items())
    if ctx.mutations:
        probes += [(p, ("HIGH", None)) for p in mutation_paths()]
    for path, (sev, sig) in probes:
        try:
            r = ctx.client.fetch(ctx.root + path, follow=False)
        except FetchError as e:
            errors.append(f"{ctx.root}{path} : {e}")
            continue
        if r.status != 200 or not r.body:
            continue
        # Soft-404 / SPA : un site qui renvoie 200 + la page d'app pour TOUT chemin
        # ne doit pas faire passer l'accueil pour un fichier exposé. Un .env/.json/
        # .yml/clé n'est jamais du HTML.
        head = r.body[:600].lstrip().lower()
        if "html" in r.ctype.lower() or head.startswith(b"<!doctype") or head.startswith(b"<html"):
            continue
        hit = sig(r.body, r.ctype) if sig else _MARKERS(r.body, r.ctype)
        if not hit:
            continue
        url = ctx.root + path
        text = r.body.decode("utf-8", "replace")
        blobs.append(Blob(url, text, True))
        findings.append(Finding(
            "EXPOSED_FILE", sev, "high", "exposure",
            f"Fichier de config accessible publiquement : {path}", url))
    return blobs, findings, errors
