"""Services e-mail (SMTP/API) et SMS reconnus, et clés à format fixe (FORMATS).

Données PILOTÉES PAR FICHIER : les listes MAIL/SMS et les motifs FORMATS vivent
dans clearkey/data/providers.json (chargé et compilé à l'import). Ajouter un
fournisseur = éditer ce JSON, pas le code. Si le fichier manque ou est illisible,
on retombe sur les listes INTÉGRÉES ci-dessous (zéro dépendance, aucune régression).

Base reprise de InfraGuard (Hubb0x0/fusion-vault-checkov-trivy), module éprouvé.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

# --- Repli intégré (source de vérité si le JSON manque) ----------------------
BUILTIN_MAIL = {
    "sendgrid": "SendGrid", "mailgun": "Mailgun", "mailjet": "Mailjet", "brevo": "Brevo",
    "sendinblue": "Brevo", "postmark": "Postmark", "sparkpost": "SparkPost",
    "mandrill": "Mandrill", "mailchimp": "Mailchimp", "resend": "Resend",
    "mailersend": "MailerSend", "mailtrap": "Mailtrap", "smtp2go": "SMTP2GO",
    "elasticemail": "Elastic Email", "elastic_email": "Elastic Email", "pepipost": "Pepipost",
    "netcore": "Netcore", "socketlabs": "SocketLabs", "zeptomail": "ZeptoMail",
    "sendpulse": "SendPulse", "mailerlite": "MailerLite", "amazonses": "Amazon SES",
    "aws_ses": "Amazon SES", "ses_smtp": "Amazon SES", "email-smtp": "Amazon SES",
    "mailpace": "MailPace", "smtp_com": "SMTP.com", "turbosmtp": "turboSMTP",
    "turbo_smtp": "turboSMTP", "scaleway": "Scaleway TEM", "postal": "Postal",
    "sendgrid_api_key": "SendGrid", "mailgun_api_key": "Mailgun", "mg_api_key": "Mailgun",
    "mailersend_api_key": "MailerSend", "ionos": "IONOS", "gandi": "Gandi",
    "gmail": "Gmail", "office365": "Microsoft 365", "outlook": "Outlook",
    "loops": "Loops", "postmarkapp": "Postmark",
}
BUILTIN_SMS = {
    "twilio": "Twilio", "vonage": "Vonage", "nexmo": "Vonage (Nexmo)", "plivo": "Plivo",
    "messagebird": "MessageBird", "sinch": "Sinch", "infobip": "Infobip", "telnyx": "Telnyx",
    "clicksend": "ClickSend", "clickatell": "Clickatell", "textmagic": "TextMagic",
    "textlocal": "Textlocal", "bandwidth": "Bandwidth", "bulksms": "BulkSMS", "msg91": "MSG91",
    "smsapi": "SMSAPI", "esendex": "Esendex", "ovh": "OVH", "smsfactor": "SMSFactor",
    "smsmode": "smsmode", "octopush": "Octopush", "allmysms": "allmySMS", "spothit": "Spot-Hit",
    "spot_hit": "Spot-Hit", "primotexto": "Primotexto", "africastalking": "Africa's Talking",
    "africas_talking": "Africa's Talking", "termii": "Termii", "kavenegar": "Kavenegar",
    "gatewayapi": "GatewayAPI", "cm_telecom": "CM.com", "routee": "Routee", "d7networks": "D7",
    "signalwire": "SignalWire", "telesign": "TeleSign", "unifonic": "Unifonic",
    "netgsm": "Netgsm", "smsglobal": "SMSGlobal", "burst_sms": "Burst SMS",
    "aliyun_sms": "Alibaba SMS", "seven_io": "seven.io", "sms77": "seven.io",
    "bird": "Bird (MessageBird)", "46elks": "46elks", "bulkgate": "BulkGate",
    "mitto": "Mitto", "wavecell": "Wavecell (Sinch)", "textbelt": "Textbelt",
    "simpletexting": "SimpleTexting", "ringcentral": "RingCentral", "twizo": "Twizo",
    "brevo_sms": "Brevo SMS", "mailjet_sms": "Mailjet SMS", "sms_partner": "SMS Partner",
    "smspartner": "SMS Partner", "levelupcloud": "LevelUp", "didww": "DIDWW",
    "freemobile": "Free Mobile", "free_mobile": "Free Mobile",
}
# (motif, kind, nom). L'ordre compte.
BUILTIN_FORMATS = [
    (r"\bSG\.[\w-]{16,32}\.[\w-]{32,64}", "mail", "SendGrid"),
    (r"\bxsmtpsib-[0-9a-f]{64}-\w{16}", "mail", "Brevo (SMTP)"),
    (r"\bxkeysib-[0-9a-f]{64}-\w{16}", "mail", "Brevo (API)"),
    (r"\bkey-[0-9a-f]{32}\b", "mail", "Mailgun"),
    (r"\b[0-9a-f]{32}-us\d{1,2}\b", "mail", "Mailchimp"),
    (r"\bre_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{20,}", "mail", "Resend"),
    (r"\bmlsn\.[0-9a-f]{64}\b", "mail", "MailerSend"),
    (r"\bapi-[0-9A-Fa-f]{32}\b", "mail", "SMTP2GO"),
    (r"\bPC-[0-9A-Fa-f]{40}\b", "mail", "Postmark"),
    (r"\bSK[0-9a-f]{32}\b", "sms", "Twilio"),
    (r"\bAC[0-9a-f]{32}[\"']\s*,\s*[\"'][0-9a-f]{32}[\"']", "sms", "Twilio"),
    (r"\bKEY[0-9A-F]{32}_\w{20,}", "sms", "Telnyx"),
]

_DATA = Path(__file__).parent / "data" / "providers.json"


def _load():
    """(MAIL, SMS, FORMATS) depuis le JSON si possible, sinon le repli intégré."""
    try:
        raw = json.loads(_DATA.read_text(encoding="utf-8"))
        mail = {str(k): str(v) for k, v in raw["mail"].items()}
        sms = {str(k): str(v) for k, v in raw["sms"].items()}
        fmts = [(f["pattern"], f["kind"], f["name"]) for f in raw["formats"]]
        compiled = [(re.compile(p), k, n) for p, k, n in fmts]  # lève si un motif est invalide
        if mail and sms and compiled:
            return mail, sms, compiled
    except Exception:
        pass
    return dict(BUILTIN_MAIL), dict(BUILTIN_SMS), \
        [(re.compile(p), k, n) for p, k, n in BUILTIN_FORMATS]


MAIL, SMS, FORMATS = _load()
GENERIC = {"mail": re.compile(r"smtp|mail", re.I), "sms": re.compile(r"(?<![a-z])sms", re.I)}


def _word(names) -> re.Pattern:
    # Frontière de mot des deux côtés : avant, pas de lettre (casse ignorée) ;
    # APRÈS, pas de lettre MINUSCULE (sensible à la casse via (?-i:…)). Ainsi un
    # nom court comme « ovh » ne matche plus « overhead », ni « tem » « temperature »,
    # tout en gardant le camelCase (« sendgridApiKey » : « sendgrid » suivi d'un « A »
    # majuscule = nouveau mot, donc toujours reconnu).
    return re.compile("(?<![a-z])(" + "|".join(sorted(map(re.escape, names), key=len, reverse=True))
                      + r")(?-i:(?![a-z]))", re.I)


_MAIL, _SMS = _word(MAIL), _word(SMS)


def identify(text: str) -> tuple[str, str] | None:
    """('mail' | 'sms', nom du service) d'après les noms présents dans un texte."""
    if m := _SMS.search(text):
        return "sms", SMS[m[1].lower()]
    if m := _MAIL.search(text):
        return "mail", MAIL[m[1].lower()]
    if GENERIC["sms"].search(text):
        return "sms", "service SMS"
    if GENERIC["mail"].search(text):
        return "mail", "SMTP"
    return None
