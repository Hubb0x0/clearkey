# Détecteurs de clearkey — portée et limites

Transparence = confiance. Ce document dit, pour chaque famille de détecteurs, ce
qu'elle **attrape**, ce qu'elle **rate**, et ses **faux positifs connus**. La
précision/rappel sur le corpus de référence est mesurée en CI
(`tests/test_metrics.py`, plancher 0,95).

> Invariant : aucune **valeur** de secret n'entre jamais dans un finding ni dans
> un rapport. Les valeurs en clair ne sortent que sur l'écran, via `--show-secrets`.

## 1. Format reconnu (`secretscan`) — confiance « high »

Clés à format fixe reconnues par motif : AWS (AKIA/ASIA), clé privée PEM, Stripe
`sk_live`/`sk_test`, jetons GitHub/GitLab, Slack (token/webhook/app), Anthropic,
OpenAI, npm, Shopify, DigitalOcean, Square, PayPal, Google OAuth secret, Discord,
Telegram, Hugging Face, Databricks, Doppler, Linear, Notion, Grafana, FCM, PyPI,
JWT, Basic-Auth, Bearer, cookies de session.

- **Attrape** : un jeton dont le format est caractéristique, où qu'il soit dans le texte.
- **Rate** : un jeton sous la longueur minimale ; un jeton dont la valeur contient
  un marqueur de gabarit (`1234567`, `xxxx`, 6 caractères identiques d'affilée) —
  écarté par prudence ; un format propriétaire non listé.
- **Faux positifs** : faibles (ancrage sur le format). Clés d'exemple des docs
  (Stripe, AWS, SendGrid…) écartées par liste exacte (`EXAMPLE_VALUES`).
- **Publiques par conception** (gravité INFO) : clé API Google (`AIza`),
  identifiant OAuth Google, clé publiable Stripe (`pk_`), jeton public Mapbox.

## 2. Nom + contexte (`credentials`) — confiance « medium »

`CLE = valeur` où le nom « sent » le secret (`*password`, `*secret`, `*token`,
`*api_key`…), chaînes de connexion (DSN `scheme://user:pass@hôte`), `JDBC`,
`.login("user","pass")`, et identifiants dans une URL. Rattache au fournisseur
(SendGrid, Twilio, base de données…) via le voisinage (`EMAIL_HOST=smtp.…`).

- **Attrape** : SMTP/SMS/DB/OAuth/API nommés, même sans format fixe.
- **Rate** : un secret sans nom révélateur **et** sans format fixe (sauf s'il
  ressort par l'entropie, §4) ; une valeur hors d'un littéral en HTML/JS.
- **Faux positifs** : atténués — gabarits (`<…>`, `${…}`, `your_`, `changeme`,
  `placeholder`, `replace_me`…) et valeurs/domaines d'exemple (`example.com`) écartés.
- **Clé `<produit>_api_key`** : rattachée à SON produit (règle `API_KEY_CREDENTIAL`,
  ex. fournisseur « TinyMCE »), jamais à un hôte mail voisin.

## 3. Déobfuscation (`deobfuscate`) — avant le scan

Re-scanne les clés **base64**, **concaténées** (`"SG."+"abc"+"def"`) et
`fromCharCode(...)`.

- **Attrape** : une clé masquée par ces trois techniques courantes.
- **Rate** : une valeur assemblée à l'exécution autrement (variables, boucles,
  chiffrement). Volontairement **borné** (`MAX_LITERALS`) pour rester linéaire et
  ne jamais geler — une page hostile ne peut pas provoquer de retour arrière
  catastrophique.

## 4. Entropie — confiance « low »

Chaînes longues à forte entropie non reconnues autrement.

- **Attrape** : un secret à l'allure aléatoire sans nom ni format connu.
- **Rate** : un secret court ou peu aléatoire.
- **Faux positifs** : plus élevés — d'où la confiance « low » ; filtrable avec
  `--min-confidence medium`.

## Traitements après détection

- **Regroupement (#1)** : un même secret vu sur N pages = **un** finding listant
  ses N emplacements. Clé de regroupement : `(règle, fournisseur, titre)`.
  *Limite* : deux secrets **distincts** partageant exactement règle + fournisseur +
  titre sont présentés comme un seul groupe — par conception, aucune valeur n'est
  stockée pour les distinguer. En pratique, des noms de clé différents donnent des
  titres différents.
- **Gravité contextuelle (#2)** : une clé **publique par conception** (TinyMCE,
  reCAPTCHA, Mapbox, Firebase, Segment, Sentry, Pusher, Intercom, Algolia,
  Google Maps) est ramenée à `LOW` ; un secret **confirmé vivant** (`--check-live`)
  passe à `CRITICAL`, ce qui prime sur tout.
- **Comparaison (#4)** : `--baseline rapport.json` marque chaque finding
  `nouveau`/`inchangé` et liste ceux `corrigés` depuis la référence.

## Mesure (#3)

`tests/test_metrics.py` étiquette un corpus (vrais positifs + leurres) et impose
précision ≥ 0,95 et rappel ≥ 0,95. **Un faux positif constaté s'ajoute comme
leurre** au corpus ; faire remonter la précision devient alors une exigence de CI.
