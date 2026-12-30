# clearkey

> Chasse **exhaustive** aux identifiants **SMTP** et **clés d'API** exposés en clair,
> à partir d'une liste d'URL (vos actifs). Un seul but, couverture maximale.
> Lecture seule, non destructeur, **vos actifs uniquement**.

clearkey part d'une ou plusieurs URL et va chercher les secrets *partout* où ils
traînent en pratique : le HTML et les bundles JS livrés, les **source maps**, les
objets de config inline, les variables à préfixe public « baquées » au build, les
service workers, les fichiers de config devinables (et leurs sauvegardes), les
endpoints qui recrachent la config (`/actuator/env`, phpinfo…), les en-têtes de
réponse, les listings de répertoire, les archives, les dépôts `.git` exposés, les
**versions archivées** (Wayback) et les **buckets cloud** listables.

Briques de détection reprises du projet éprouvé
[InfraGuard](https://github.com/Hubb0x0/fusion-vault-checkov-trivy) ; clearkey est
un outil neuf, autonome, à but unique. **Stdlib pure, zéro dépendance.**

## Installation

```bash
pip install -e .          # expose la commande « clearkey »
# ou sans installer :
python -m clearkey --help
```

## Utilisation

```bash
clearkey urls.txt                      # un URL par ligne (# = commentaire)
clearkey https://exemple.com           # exhaustif par défaut
clearkey https://a https://b --fast    # mode léger (pas de crawl/mutations/archive/buckets)
clearkey urls.txt -f html -o rapport.html
clearkey https://exemple.com --check-live        # teste si les clés sont encore actives
clearkey https://exemple.com --show-secrets      # valeurs en clair à l'écran (jamais dans un fichier)
```

La confirmation de propriété est demandée (ou `--i-own-these-assets` en CI).

### Scripts de démarrage (dossier `resultats/`)

Pour lancer un scan sans retaper la commande, et ranger chaque rapport dans un
dossier horodaté :

- **Windows** : double-clique **`scan.bat`** → il **demande le fichier `.txt`**
  contenant les URL (une par ligne ; défaut `urls.txt`), ou
  `scan.bat https://exemple.com` pour passer les URL en argument.
- **Mode offensif** (tes actifs) : **`scan-aggressive.bat`** — attaques actives
  Nuclei + WPScan (voir « Mode offensif » plus bas).
- **Autres systèmes** : lance directement `python -m clearkey …` (voir ci-dessous).

Copie `urls.exemple.txt` en `urls.txt`, mets-y tes URL (une par ligne), puis
lance le script : à l'invite, valide simplement `urls.txt` (ou indique un autre
chemin — le glisser-déposer du fichier sur l'invite fonctionne).

Les deux demandent une confirmation de propriété, activent `--check-live`, puis
écrivent `rapport.html` + `.json` + `.sarif` dans `resultats/<horodatage>/` et
ouvrent automatiquement le rapport HTML et le dossier. En interne :

```bash
clearkey <urls> --check-live --i-own-these-assets --out-dir resultats/<horodatage>
```

`--out-dir DOSSIER` fait tout cela en **un seul scan** et peut s'utiliser seul.

### Options principales

| Option | Effet |
|---|---|
| *(défaut)* | **exhaustif** : crawl profond + tous les chemins + mutations + archive + buckets |
| `--fast` | léger : page d'accueil + chemins de base + endpoints + en-têtes |
| `--max-pages N` | pages max crawlées par site |
| `--max-snapshots N` | captures Wayback max par URL |
| `--no-wayback` / `--no-buckets` / `--no-mutations` | retirer une source |
| `--check-live` | vérifie en lecture seule si une clé est active **et ses droits** (SendGrid/Mailgun/Stripe/GitHub/Twilio/Postmark/Brevo/Mailjet/SparkPost/Mailchimp/AWS SES) |
| `--show-secrets` | affiche les valeurs à l'écran (refusé avec `-o` ou un format ≠ table) |
| `--min-confidence {high,medium,low}` | filtre l'affichage par confiance |
| `--fail-on {critical,high,medium,low,info,none}` | code de sortie 1 pour la CI |
| `--baseline RAPPORT.json` | comparer à un rapport antérieur : marque les findings **nouveaux**, liste ceux **corrigés** |
| `-f {table,json,html,sarif,junit}` | format de sortie |
| `--quiet` | masquer l'avancement en direct |
| `--by-host` | réduire la liste aux hôtes distincts, scanner chaque **site** une fois (exhaustif) |
| `--pages` | **mode liste de pages** : fetch exactement chaque URL une fois (sans re-crawl), groupé par hôte et poli |
| `--async` | avec `--pages` : ordonnancer les fetches via **asyncio** (plafond = `--workers`) |
| `--no-nuclei` / `--no-wpscan` | ne pas lancer l'outil externe correspondant |
| `--nuclei-bin` / `--wpscan-bin` | chemin du binaire (sinon cherché dans le PATH) |
| `--nuclei-args` / `--wpscan-args` | arguments natifs supplémentaires (pass-through intégral) |
| `--nuclei-timeout` / `--wpscan-timeout` | temps mur max du processus (défaut 300 s / 600 s) |
| `--integration-workers N` | processus Nuclei/WPScan simultanés max (défaut 4) |
| `--wpscan-api-token JETON` | jeton WPVulnDB (sinon `$WPSCAN_API_TOKEN`) |
| `--no-trufflehog` | ne pas lancer TruffleHog sur le contenu récupéré |
| `--trufflehog-bin` | chemin du binaire trufflehog (sinon cherché dans le PATH) |
| `--trufflehog-args` | arguments natifs supplémentaires (pass-through intégral) |
| `--trufflehog-timeout` | temps mur max du processus trufflehog (défaut 600 s) |
| `--trufflehog-only-verified` | ne garder que les secrets **vérifiés vivants** (anti-faux-positifs) |
| `--aggressive` | **mode offensif** (vos actifs uniquement) : Nuclei DAST/intrusive + WPScan agressif |
| `--wpscan-passwords CHEMIN` | wordlist WPScan → active le **brute force** (avec `--aggressive`) |
| `--wpscan-usernames COMPTES` | comptes à forcer par WPScan (défaut `admin`) |
| `--user-agent STR` / `--random-user-agent` | User-Agent fixe / aléatoire, **partout** (cœur + Nuclei + WPScan) |
| `--header "K: V"` (répétable) / `--cookie "…"` | en-têtes / cookie ajoutés partout |
| `--proxy URL` | proxy explicite, partout |
| `--insecure` | désactive la vérification TLS (défaut : **activée**) |
| `--stealth` | mode furtif anti-WAF : détection passive + lenteur |
| `--throttle MS` | délai mini entre requêtes (ms), partout |
| `--no-cleartext-file` | ne pas écrire `secrets-en-clair.txt` dans `--out-dir` |

### Grandes listes d'URL (dizaines de milliers)

Donner des dizaines de milliers d'URL en mode exhaustif est un contresens :
chaque URL relancerait un crawl complet, et si la liste ne couvre que quelques
hôtes, les sites sont martelés. Deux modes adaptés :

```bash
# Scanner chaque SITE une fois (dédupe par hôte, exhaustif) :
clearkey liste.txt --by-host --check-live --i-own-these-assets --out-dir resultats/run

# Scanner EXACTEMENT chaque page de la liste, une fois, groupé par hôte :
clearkey liste.txt --pages --async --check-live --i-own-these-assets --out-dir resultats/run
```

`scan.bat` bascule automatiquement en `--pages --async` au-delà de
1000 URL. Le mode page par page reste **séquentiel par hôte** (poli, `--delay`),
les hôtes en parallèle.

**Vitesse automatique** : par défaut `--workers` vaut **AUTO** — clearkey met
autant de workers que d'hôtes distincts (1 hôte par worker, plafonné à 100). Une
liste de 63 000 URL sur ~100 hôtes est donc parcourue en parallèle sur tous les
hôtes à la fois, sans réglage manuel. Chaque hôte reste poli (séquentiel). Pour
forcer une valeur, passez `--workers N`.

**Rapport au fil de l'eau** : avec `--out-dir`, `rapport.json/.html/.sarif` sont
réécrits (atomiquement) **après chaque hôte terminé**. On a donc déjà des
résultats pendant le scan, et un rapport exploitable **même si le scan est
interrompu**.

> **async** : clearkey reste 100 % stdlib. `urllib` étant synchrone, `--async`
> ordonnance les fetches via `asyncio` mais délègue chaque fetch bloquant à un
> thread (`asyncio.to_thread`). L'intérêt est l'ordonnancement fin et un plafond
> de concurrence précis sur des dizaines de milliers de pages — pas un socket
> non bloquant. Sans `--async`, le même mode tourne sur un pool de threads.

### Affichage en direct

Pendant le scan, clearkey affiche l'avancement **en direct** sur la sortie
d'erreur (une ligne par hôte, les étapes qui trouvent des indices, puis un
récapitulatif), par exemple :

```
▶  exemple.com — analyse en cours…
   ↳ exemple.com · fichiers devinés : 2 indice(s)
✓  exemple.com — 3 indice(s) en clair
·  autre.com — aucune valeur en clair
🔑 vérification des clés encore actives (3)…
```

**Aucune valeur de secret n'y apparaît** — seulement l'hôte, l'étape et un
décompte. L'affichage va sur `stderr`, donc il ne pollue pas le JSON/HTML.
Les URL de domaines différents sont traitées **en parallèle** par un pool de
threads (`--workers`, défaut 4) — pas d'`asyncio`, le projet reste 100 % stdlib.
Ajoutez `--quiet` pour ne garder que le rapport.

## Outils externes : Nuclei, WPScan & TruffleHog

En plus de ses collecteurs natifs, clearkey lance **[Nuclei](https://github.com/projectdiscovery/nuclei)**
et **[WPScan](https://github.com/wpscanteam/wpscan)** **pendant** la recherche de
secrets (en parallèle, même scan), et replie leurs résultats dans le rapport
unifié comme findings de catégorie `vuln` (`NUCLEI:<template>`, `WPSCAN:VULN`…).
**[TruffleHog](https://github.com/trufflesecurity/trufflehog)** complète la
détection de secrets sur **le contenu que clearkey a récupéré** (findings
`TRUFFLEHOG:<détecteur>`, catégorie `secret`) : ~800 détecteurs, vérification
« valide/mort » et décodage base64/hex intégré.

- **Installation = prérequis** (pas des paquets pip — clearkey reste zéro-dépendance) :
  - Nuclei : binaire Go — `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
    (ou une release). Pensez à `nuclei -update-templates`.
  - WPScan : gem Ruby — `gem install wpscan`.
  - TruffleHog : binaire Go — release depuis
    [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog/releases),
    ou `brew install trufflehog`.
- **Auto-activation** : si le binaire est présent dans le `PATH` (ou donné via
  `--nuclei-bin`/`--wpscan-bin`/`--trufflehog-bin`), l'outil tourne
  automatiquement. Absent → il est simplement ignoré (un avertissement sur
  `stderr`), le reste du scan continue.
- **Désactivation** : `--no-nuclei` / `--no-wpscan` / `--no-trufflehog`.
- **Pass-through intégral** : `--nuclei-args "…"` / `--wpscan-args "…"` /
  `--trufflehog-args "…"` passent n'importe quels arguments natifs (y compris
  l'énumération/brute-force WPScan `--passwords`, `-e u`, etc.). Rien n'est
  filtré — **vos actifs uniquement**.
- **Jeton WPScan** : `--wpscan-api-token` ou `$WPSCAN_API_TOKEN` (base WPVulnDB).
- **TruffleHog — fonctionnement** : clearkey dépose le contenu récupéré
  (HTML/JS/config, dédupliqué) dans un **dossier temporaire sécurisé**, borné et
  **supprimé en fin de scan**, puis lance `trufflehog filesystem` dessus une fois
  la collecte terminée. `--trufflehog-only-verified` ne garde que les secrets
  **confirmés vivants** (anti-faux-positifs) ; sinon tout remonte, les vérifiés
  marqués CRITICAL. Temps mur borné par `--trufflehog-timeout` (défaut 600 s).
- **Concurrence** : au plus `--integration-workers` (défaut 4) processus
  Nuclei/WPScan à la fois, sur l'ensemble des hôtes ; temps mur borné par
  `--nuclei-timeout`/`--wpscan-timeout`.

> ⚠️ **Tests actifs.** Contrairement au cœur de clearkey (GET/HEAD, lecture
> seule), Nuclei et WPScan effectuent des **requêtes actives** contre la cible,
> et la vérification TruffleHog fait des **appels sortants** (lecture seule) aux
> fournisseurs pour tester les clés trouvées. Ne les utilisez que sur des actifs
> que vous possédez. clearkey ne recopie **jamais** les valeurs capturées
> (Nuclei `extracted-results`, TruffleHog `Raw`) dans ses findings.

### Mode offensif (`--aggressive`) — vos actifs uniquement

Un seul interrupteur pousse Nuclei et WPScan à fond. clearkey reste **lecture
seule par défaut** : ces attaques actives ne tournent **que** si vous passez
`--aggressive` (jamais automatiquement).

- **Nuclei** reçoit `-dast -fuzzing-mode multiple -fuzzing-type replace -tags
  intrusive,default-login` → fuzzing/DAST (SQLi/XSS/SSTI via les templates DAST),
  sondes intrusives, essais d'identifiants. L'OOB (Interactsh) est déjà actif par
  défaut dans Nuclei ; pour un serveur self-hosted, `--nuclei-args "-iserver … -itoken …"`.
- **WPScan** reçoit `--enumerate vp,vt,tt,cb,dbe,u,m --plugins-detection
  aggressive`. Le **brute force** de connexion ne s'ajoute (`--password-attack
  wp-login`) **que** si vous fournissez une wordlist via `--wpscan-passwords`
  (comptes via `--wpscan-usernames`, défaut `admin`).

Le préréglage est injecté **avant** vos `--nuclei-args`/`--wpscan-args`, qui
peuvent donc l'affiner ou le surcharger. DAST et brute force sont lents → pensez
à relever `--nuclei-timeout`/`--wpscan-timeout`.

**Wordlists en Docker** : si `wpscan` tourne via le wrapper Docker, le conteneur
ne voit pas vos fichiers Windows. Le wrapper monte `%USERPROFILE%\wordlists` en
`/wordlists` (lecture seule) ; passez donc `--wpscan-passwords
/wordlists/passwords.txt`. Déposez vos listes dans ce dossier.

Lanceur clic : **`scan-aggressive.bat`** (demande la wordlist, met `--aggressive`
et les timeouts élevés). Pour un scan normal, `scan.bat`.

### Furtivité & HTTP (gérer les WAF) — s'applique à **tout le tool**

Ces réglages s'appliquent au trafic **propre de clearkey** (ses GET/HEAD) **et**
à Nuclei **et** à WPScan — un WAF bloque tout le monde, pas seulement WPScan.
Tous opt-in ; sans eux, le comportement est identique à aujourd'hui.

- **Identité** : `--user-agent "…"` (UA fixe) ou `--random-user-agent` (un UA
  navigateur réaliste choisi une fois pour tout le scan) ; `--header "K: V"`
  (répétable) ; `--cookie "a=b; c=d"`.
- **Réseau** : `--proxy http://host:port` (proxy explicite, sinon
  `$HTTP(S)_PROXY`) ; `--insecure` pour ignorer les erreurs TLS (désactivé par
  défaut — n'affaiblit le TLS que si vous le passez).
- **Volume / anti-WAF** : `--throttle MS` (délai mini entre requêtes) et
  `--stealth` (préréglage furtif : détection **passive** côté WPScan, débit
  réduit côté Nuclei, lenteur côté cœur). `--stealth` est l'opposé d'`--aggressive`
  — ne les combinez pas.

```powershell
python -m clearkey https://monsite.com --i-own-these-assets --stealth --random-user-agent --proxy http://127.0.0.1:8080
```

### Secrets en clair → `secrets-en-clair.txt`

Avec `--out-dir`, dès qu'au moins un secret est détecté, clearkey écrit
`secrets-en-clair.txt` dans le dossier de résultats : un fichier **structuré**
(vrais secrets d'abord, jetons publics à part) montrant les valeurs **en clair**,
précédé d'un bandeau d'avertissement. Le fichier est écrit de façon atomique, en
permissions `0600`, et le dossier `resultats/` est déjà `.gitignore`. Désactivez-le
avec `--no-cleartext-file`, ou préférez le coffre chiffré (`--vault`).

## Ce que chaque finding indique

Sévérité · **confiance** (`high` = format reconnu, `medium` = nom + contexte,
`low` = entropie) · emplacement(s) · fournisseur (si connu) · statut (avec
`--check-live`). **La valeur du secret n'est jamais incluse** dans un rapport ;
elle ne s'affiche qu'à l'écran via `--show-secrets`.

- **Un secret, pas une ligne par page** : une même clé vue sur N pages donne
  **un** finding listant ses N emplacements (regroupement par `règle+fournisseur+titre`).
- **Gravité selon le contexte** : une clé **publique par conception** (TinyMCE,
  reCAPTCHA, Mapbox…) est en `LOW` ; un secret **confirmé vivant** (`--check-live`)
  passe en `CRITICAL`.

La portée et les **limites de chaque détecteur** sont documentées dans
[`docs/DETECTEURS.md`](docs/DETECTEURS.md) ; la précision/rappel est mesurée en CI.

## Sources couvertes

1. HTML de la page + **crawl profond** multi-pages
2. Bundles **JS** même-domaine + leurs **source maps** (`sourcesContent`)
3. Config inline (`window.__ENV__`, `__CONFIG__`, `__RUNTIME_CONFIG__`…)
4. Variables à **préfixe public** (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`,
   `VUE_APP_`, `NUXT_PUBLIC_`, `GATSBY_`) + motif **EmailJS**
5. **Service workers** (`/sw.js`…) et manifest PWA
6. **Commentaires** HTML/JS
7. **Fichiers de config** devinables : dotenv (+ variantes), Laravel, Spring,
   Rails, Node, .NET, WordPress, docker-compose, Terraform state, CI
   (GitHub/GitLab/Jenkins/CircleCI/Netlify/Vercel), k8s values
8. **Générateur de mutations** (`.bak/.old/.orig/.save/.swp/~/.tmp/(1)`) sur chaque config
9. **Endpoints de config** : `/actuator/env` & `/configprops` (JSON aplati),
   phpinfo/debug, `/api/config`·`/api/settings`·`/api/v1/me`, **introspection GraphQL**
10. **En-têtes** de réponse (`X-Api-Key` et équivalents)
11. **Listing de répertoire** activé → récupération des fichiers config/backup listés
12. **Archives** (`backup.zip/.tar.gz/.sql`, `dump.sql`) et **dépôt `.git`** exposé
13. **Versions archivées** (Wayback CDX, contenu brut via `id_`)
14. **Buckets cloud** listables (S3/GCS/Azure) dérivés du domaine → objets sensibles

## Détection

- **Format** (`providers.FORMATS` + `secretscan`) : SendGrid, Brevo, Mailgun,
  Mailchimp, Resend, MailerSend, SMTP2GO, Twilio, Telnyx, AWS, compte de service
  GCP, Stripe, GitHub/GitLab, Slack, npm, Shopify, DigitalOcean, OpenAI,
  Anthropic, clés privées PEM, JWT…
- **Clés obfusquées** (bloc *recall*) : blobs **base64**, **concaténations** JS
  (`"SG."+"abc"`), `String.fromCharCode(…)` — décodés puis re-scannés (un format
  reconnu après décodage reste `high`).
- **Chaînes de connexion / DSN** : `MAILER_DSN` (Symfony), `EMAIL_URL`,
  `SMTP_URL`, bloc **Django** (`EMAIL_HOST`/`EMAIL_HOST_USER`/`EMAIL_HOST_PASSWORD`),
  objet **Nodemailer** (`auth:{user,pass}`) — rattachés au fournisseur via l'hôte.
- **SES** : nom d'utilisateur SMTP Amazon SES (clé IAM `AKIA…`) en contexte mail.
- **Bases de données** : chaînes de connexion `postgres://`, `mysql://`,
  `mongodb(+srv)://`, `redis://`, `amqp://`… (user:pass@host), paramètres JDBC,
  et variables `DB_PASSWORD`/`POSTGRES_PASSWORD`… → `DB_CREDENTIAL`.
- **Basic-Auth & sessions** : en-tête `Authorization: Basic/Bearer …`, jetons de
  session (`sessionid=`, `connect.sid`, `PHPSESSID`…).
- **OAuth** : secret client Google (`GOCSPX-…`), paires `client_secret`.
- **Autres plateformes** : Slack app, Discord, Telegram, Hugging Face, Databricks,
  Doppler, Linear, Notion, Grafana Cloud, Firebase FCM, PyPI…
- **Nom + contexte voisin** (user/host/port/service autour de la valeur).
- **Entropie de Shannon** pour les clés sans format fixe, uniquement dans les
  fichiers de config, près d'un contexte key/secret/token/mail/smtp/sms.
- Filtrage renforcé des gabarits et **clés d'exemple** des docs (`sk_test_…`,
  `…EXAMPLE`, domaines `example.com`/`test`) → les findings `high` sont fiables.

Les fournisseurs e-mail/SMS et les motifs `FORMATS` sont **pilotés par données**
dans [`clearkey/data/providers.json`](clearkey/data/providers.json) : ajouter un
fournisseur = éditer ce JSON (repli intégré si le fichier manque).

## Sûreté

- Lecture seule : uniquement GET/HEAD (une seule requête POST, l'introspection
  GraphQL, sans mutation). Aucune charge destructrice, aucun essai de mot de passe.
- Vos actifs uniquement (confirmation de propriété).
- Aucune valeur de secret dans les findings ni les rapports **structurés**
  (table/json/html/sarif/junit). Seuls `secrets-en-clair.txt` (opt-out) et le
  coffre chiffré (`--vault`) contiennent des valeurs.
- **Exception explicite** : les intégrations `--nuclei`/`--wpscan` sortent de ce
  cadre lecture seule (requêtes actives), et la vérification `--trufflehog`
  fait des appels sortants vers les fournisseurs ; TruffleHog matérialise aussi
  le contenu récupéré dans un dossier temporaire (borné, supprimé en fin de
  scan). Tous auto-activés si installés, bornés et réservés à vos actifs. Voir
  « Outils externes » ci-dessus.

## Développement

```bash
python -m pytest -q      # tests mockés par source et par détecteur, zéro réseau
```

## Licence

MIT.
