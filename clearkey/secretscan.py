"""Secrets à haute valeur reconnaissables à leur FORMAT (repris de InfraGuard).

AUCUNE valeur n'entre dans un Finding : scan_lines renvoie la ligne en clair
seulement pour le canal --show-secrets, et le libellé est toujours générique.
"""
from __future__ import annotations

import re

# (règle, gravité, libellé générique, motif). L'ordre compte (ANTHROPIC avant OPENAI).
_RAW = [
    ("AWS_ACCESS_KEY", "HIGH", "Clé d'accès AWS (AKIA/ASIA)",
     r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GCP_SERVICE_ACCOUNT", "HIGH", "Clé de compte de service Google (JSON)",
     r'"type"\s*:\s*"service_account"'),
    ("PRIVATE_KEY", "HIGH", "Clé privée (PEM)",
     r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("STRIPE_SECRET", "HIGH", "Clé secrète Stripe (live)",
     r"\b[sr]k_live_[0-9A-Za-z]{10,}"),
    ("STRIPE_TEST", "MEDIUM", "Clé secrète Stripe (test)",
     r"\b[sr]k_test_[0-9A-Za-z]{10,}"),
    ("GITHUB_PAT", "HIGH", "Jeton GitHub (fine-grained)",
     r"\bgithub_pat_[0-9A-Za-z_]{82}\b"),
    ("GITHUB_TOKEN", "HIGH", "Jeton GitHub",
     r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b"),
    ("GITLAB_PAT", "HIGH", "Jeton GitLab",
     r"\bglpat-[0-9A-Za-z_-]{20}\b"),
    ("SLACK_WEBHOOK", "HIGH", "Webhook entrant Slack",
     r"https://hooks\.slack\.com/services/T[0-9A-Za-z_/-]{20,}"),
    ("SLACK_TOKEN", "HIGH", "Jeton Slack",
     r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    ("ANTHROPIC_KEY", "HIGH", "Clé API Anthropic",
     r"\bsk-ant-[0-9A-Za-z_-]{40,}"),
    ("OPENAI_KEY", "HIGH", "Clé API OpenAI",
     r"\bsk-(?!ant-)(?:proj-)?[0-9A-Za-z_-]{32,}"),
    ("NPM_TOKEN", "HIGH", "Jeton npm",
     r"\bnpm_[0-9A-Za-z]{36}\b"),
    ("SHOPIFY_TOKEN", "HIGH", "Jeton Shopify",
     r"\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}\b"),
    ("DIGITALOCEAN_TOKEN", "HIGH", "Jeton DigitalOcean",
     r"\bdop_v1_[0-9a-f]{64}\b"),
    ("SQUARE_TOKEN", "HIGH", "Jeton Square",
     r"\bsq0(?:csp|atp)-[0-9A-Za-z_-]{22,}"),
    ("PAYPAL_TOKEN", "HIGH", "Jeton d'accès PayPal/Braintree",
     r"\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b"),
    ("JWT", "MEDIUM", "Jeton JWT en clair",
     r"\beyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}"),
    ("GOOGLE_API_KEY", "INFO",
     "Clé API Google (publique par conception — vérifier les restrictions)",
     r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("GOOGLE_OAUTH_ID", "INFO", "Identifiant client OAuth Google (public)",
     r"\b[0-9]{6,}-[0-9a-z]{16,}\.apps\.googleusercontent\.com\b"),
    ("STRIPE_PUBLISHABLE", "INFO", "Clé publiable Stripe (publique)",
     r"\bpk_(?:live|test)_[0-9A-Za-z]{10,}"),
    ("MAPBOX_TOKEN", "INFO", "Jeton public Mapbox",
     r"\bpk\.eyJ[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,}"),
    ("EMAILJS", "MEDIUM", "Identifiant EmailJS (envoi d'e-mails côté client — risque d'abus)",
     r"(?i)emailjs[^\n]{0,120}?\b(?:service|template|user)_[A-Za-z0-9]{6,}"),
]
_PATTERNS = [(rule, sev, label, re.compile(rx)) for rule, sev, label, rx in _RAW]

_PLACEHOLDER = re.compile(
    r"example|xxxx|placeholder|your[_-]|<[^>]+>|\{\{|changeme|todo|dummy|sample|"
    r"0000000|1234567|abcdef0123|redacted|replace[_-]?me|yourdomain|changethis|"
    r"test_?key|demo[_-]?key|foo(?:bar)?@|john\.?doe", re.I)

# Clés d'EXEMPLE publiées par les vendeurs / docs : à ne JAMAIS signaler (bloc 2c).
# On compare la valeur exacte, pour ne pas écarter une vraie clé qui ne diffère
# que par son préfixe (ex. sk_live_… vs l'exemple sk_test_…).
# Les littéraux de clés de docs sont fragmentés : la valeur complète n'apparaît
# jamais d'un seul tenant en source (sinon la protection anti-secrets de GitHub
# la bloquerait), mais est reconstruite à l'exécution — la comparaison reste exacte.
EXAMPLE_VALUES = {
    "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc",       # Stripe (docs)
    "sk_test_" + "BQokikJOvBiI2HlWgH4olfQ2",       # Stripe (docs)
    "pk_test_" + "TYooMQauvdEDq54NiTphI7jx",       # Stripe (docs)
    "AKIA" + "IOSFODNN7EXAMPLE",                    # AWS (docs)
    "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",  # AWS (docs)
    "SG." + "SENDGRID_API_KEY",                     # SendGrid (docs)
    "key-" + "3ax6xnjp29jd6fds4gc373sgvjxteol0",    # Mailgun (docs)
    "re_" + "123456789",                            # Resend (docs)
}
# Marqueurs de domaines/valeurs de test dans une valeur complète.
_EXAMPLE_RX = re.compile(
    r"@(?:example|test|localhost)\.|(?:^|[^a-z])example\.(?:com|org|net)|"
    r"@example\b|^test@|@test\.|@localhost", re.I)


def is_example(value: str) -> bool:
    """Valeur d'exemple/test connue à écarter (clés de docs, domaines example.com…)."""
    v = (value or "").strip().strip("\"'")
    return v in EXAMPLE_VALUES or bool(_EXAMPLE_RX.search(v))


def _plausible(token: str) -> bool:
    if token in EXAMPLE_VALUES or _PLACEHOLDER.search(token):
        return False
    if re.search(r"(.)\1{5,}", token):  # six caractères identiques d'affilée
        return False
    return True


def scan_lines(text: str) -> list[tuple[str, str, str, str, list]]:
    """(règle, gravité, titre générique, LIGNE en clair, contexte) par secret.
    La ligne n'est là que pour --show-secrets ; le titre n'en reprend jamais la valeur."""
    out = []
    for line in text.splitlines():
        if len(line) > 4000:
            continue
        for rule, sev, label, rx in _PATTERNS:
            m = rx.search(line)
            if m and _plausible(m.group(0)):
                out.append((rule, sev, label, line.strip(), []))
    return out


def count(text: str) -> int:
    return len(scan_lines(text))
