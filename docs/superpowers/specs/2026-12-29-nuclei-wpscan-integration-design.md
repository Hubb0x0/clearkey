# clearkey — Intégration complète de Nuclei et WPScan (conception)

> Date : 2026-12-29 · Statut : **en attente de validation** (rien n'est codé avant accord)

## 1. Intention et pourquoi

clearkey traque aujourd'hui les **secrets exposés en clair** (SMTP, clés d'API,
DSN de base de données, jetons) en **lecture seule**, **100 % stdlib**. L'objectif
de ce chantier est d'**élargir la couverture de détection** en intégrant deux
scanners de référence, **en entier** :

- **Nuclei** (ProjectDiscovery) — moteur de vulnérabilités à templates : CVE,
  panels d'admin exposés, mauvaises configurations, prises d'empreinte.
- **WPScan** — scanner WordPress : version, thèmes/plugins et leurs vulnérabilités
  connues, utilisateurs énumérables, sauvegardes de config exposées.

Exigence de l'utilisateur, mot pour mot : « garde ses fonctionnalités actuelles
\+ les fonctionnalités **complètes** de Nuclei et WPScan ». On ne réimplémente
donc rien : clearkey **lance les vrais binaires** et replie leurs résultats dans
son **rapport unifié** (table/json/html/sarif/junit, dédoublonnage, `--baseline`,
`--fail-on`, coffre, `--out-dir` au fil de l'eau).

Note de vocabulaire : l'utilisateur a dit « pour sa performance ». Ces outils
n'accélèrent pas clearkey (Nuclei le ralentit même) ; ils augmentent la
**couverture**. Le design vise la couverture, pas la vitesse.

## 2. Objectifs

- **G1** — Nuclei et WPScan **complets**, via leurs binaires, pas un sous-ensemble
  réécrit. L'utilisateur peut passer n'importe quels arguments natifs des deux outils.
- **G2** — **« Garde l'actuel » garanti pour qui n'installe rien** : si les binaires
  Nuclei/WPScan ne sont pas présents, le scan est **identique à aujourd'hui** (100 %
  stdlib, lecture seule). S'ils sont présents, ils sont **utilisés automatiquement
  pendant la recherche de secrets** (voir G6).
- **G6** — Nuclei et WPScan tournent **pendant** le scan, **en parallèle** des
  collecteurs natifs de secrets (même invocation, même rapport), pas en étape
  séparée qu'il faudrait lancer à part.
- **G3** — Résultats **normalisés en `Finding`** : ils traversent les mêmes rapports,
  le même dédoublonnage, `--baseline`, `--fail-on`, le coffre.
- **G4** — **Dégradation propre** si un binaire est absent : message clair en
  avertissement, le scan continue (jamais d'échec dur).
- **G5** — **Politesse et autorisation** respectées : confirmation de propriété
  obligatoire, cadence par hôte (`--delay`) répercutée, lancement **une fois par
  hôte** (pas une fois par URL).

## 3. Non-objectifs

- Ne pas réimplémenter la logique de Nuclei/WPScan en Python.
- Ne pas empaqueter les binaires, leurs templates, ni la base WPVulnDB.
- Le **brute-force** WPScan n'est pas ajouté par l'invocation de base, mais
  **n'est pas bloqué** s'il est passé via `--wpscan-args` (pass-through total assumé).
- Ne pas ajouter de dépendance Python (`pyproject.dependencies` reste vide) ; Nuclei
  et WPScan sont des **prérequis runtime à installer** (binaires externes), pas des
  paquets pip.

## 4. Anti-objectifs (échec même si « ça marche »)

- **A1** — Faire envoyer des **sondes actives sans garde-fou**. L'activation auto de
  Nuclei (décidée par l'utilisateur) rend les tests actifs normaux ; l'échec serait
  qu'ils partent **sans** confirmation de propriété **ni** avertissement clair. Les
  deux garde-fous (`--i-own-these-assets` + avertissement stderr) restent obligatoires,
  et le cœur natif de secrets, lui, reste strictement GET/HEAD.
- **A2** — Faire **planter** ou échouer un run simplement parce que Nuclei/WPScan
  n'est pas installé.
- **A3** — **Laisser fuiter une valeur de secret** que Nuclei/WPScan pourrait avoir
  capturée (extracteurs) dans le rapport normal : la règle « aucune valeur dans un
  Finding » s'applique aussi à ces résultats importés.

## 5. Contraintes

- Le **cœur** reste 100 % stdlib. Les outils externes sont un **runtime optionnel**
  invoqué par `subprocess`, pas une dépendance Python. C'est une **extension
  explicitement clôturée**, hors des « contraintes invariantes » du cœur, que
  l'utilisateur active sciemment.
- Python **3.9+** (matrice CI inchangée).
- **Windows + POSIX** : découverte du binaire via `shutil.which` (gère `.exe`),
  `subprocess` sans `shell=True`, arguments en liste.
- Modèle d'exécution préservé : **un hôte séquentiel, hôtes en parallèle**. Les
  intégrations tournent **une fois par racine d'hôte**.
- Aucune valeur de secret dans les Findings ni les **rapports structurés**
  (html/json/sarif) — anti-objectif A3. Le fichier `secrets-en-clair.txt` (§7.7) est
  un **canal en clair séparé et assumé**, parallèle au coffre, protégé par des
  garde-fous ; il ne remet pas en cause la règle pour les rapports.

## 6. Approches envisagées et décision

- **A — Enveloppe des binaires complets, auto-activée si présents, exécutée
  pendant le scan.** *(RETENUE)* clearkey détecte `nuclei`/`wpscan` sur le PATH ;
  s'ils sont là, il les lance **en parallèle des collecteurs natifs**, parse leur
  sortie JSON, normalise en `Finding`. **Satisfait les deux moitiés de la demande** :
  « garde l'actuel » (binaires absents → scan identique à aujourd'hui) **et**
  « utilisés aussi / complet » (binaires présents → pleine puissance, pendant la
  recherche, tous leurs arguments via `--*-args`). `--no-nuclei`/`--no-wpscan`
  pour couper ponctuellement.
- **B — Opt-in strict derrière un flag, désactivé même si installé.** Écartée :
  l'utilisateur veut qu'ils soient « utilisés aussi » sans rien retaper. Conservé
  seulement sous la forme des flags d'exclusion `--no-*`.
- **C — Réimplémentation native d'un sous-ensemble.** Rejetée : contredit
  explicitement « complètes » (G1) et impose une maintenance de templates sans fin.

## 7. Conception (le « comment » décidé)

### 7.1 Nouveau paquet `clearkey/integrations/`

On garde `sources/` pour les collecteurs natifs lecture seule ; les outils externes
vont dans un paquet distinct, ce qui matérialise la clôture :

```
clearkey/integrations/__init__.py   # contrat + helper subprocess + aiguillage par hôte
clearkey/integrations/runner.py     # lancement subprocess borné, sûr, qui ne lève jamais
clearkey/integrations/nuclei.py     # run(root, opts) -> (findings, errors)
clearkey/integrations/wpscan.py     # run(root, opts) -> (findings, errors)
```

Contrat d'un intégrateur : `run(root: str, opts) -> tuple[list[Finding], list[str]]`.
Il ne lève **jamais** (tout est capturé en `errors`), à l'image des collecteurs.

`runner.py` centralise : résolution du binaire (`opts.*_bin` sinon `shutil.which`),
`subprocess.run(..., capture_output=True, timeout=...)`, découpe stdout, gestion
`FileNotFoundError`/`TimeoutExpired`/code non nul → `errors`, jamais d'exception
qui remonte.

### 7.2 Point d'accroche : pendant le scan, une passe par hôte, concurrence bornée

Les deux outils prennent une **cible** ; les relancer par URL martèlerait l'hôte.
Décision : **une passe par racine d'hôte distincte**, lancée **pendant** le scan,
**en parallèle** des collecteurs natifs — pas en étape finale séquentielle.

**Plafond de concurrence dédié (important).** `--workers` peut auto-grimper à 100
(`AUTO_WORKERS_CAP`) : ce plafond a été pensé pour le client HTTP keep-alive, **pas**
pour lancer 100 sous-processus lourds à la fois. Les intégrations ont donc leur
**propre sémaphore**, `--integration-workers` (défaut **4**), qui borne le nombre de
processus Nuclei/WPScan simultanés, indépendamment de `--workers`.

- **Mode standard / `--by-host`** (`scan.scan`) : en parallèle du `ThreadPoolExecutor`
  qui mène les `scan_url`, un second pool borné par `--integration-workers` lance, pour
  chaque **racine d'hôte distincte** (via `bulk.hosts`), les intégrations auto-activées.
  Findings fusionnés **avant** `dedupe`.
- **Mode `--pages` / `--async`** (`bulk.scan_pages` / `scan_pages_async`) : à côté de
  `_host_enrich` (déjà « 1×/hôte »), un appel aux intégrations sur la racine de l'hôte,
  dans `do_host` (threads **et** asyncio — via `asyncio.to_thread`, le sous-processus
  étant bloquant), soumis au même sémaphore d'intégration.

Le `checkpoint` / `--out-dir` au fil de l'eau continue de fonctionner : les findings
importés rejoignent la liste accumulée.

### 7.2bis Timeouts des sous-processus

Un run Nuclei (jeu de templates par défaut) ou une énumération WPScan dure des
**minutes**. Le `--timeout` HTTP (défaut 15 s, « secondes par requête ») ne doit
**jamais** servir de timeout de sous-processus, sinon chaque passe est tuée et ne
remonte rien (fausse « dégradation propre »). Deux timeouts **dédiés**, en secondes
de temps mur :

- `--nuclei-timeout` (défaut **300**) ;
- `--wpscan-timeout` (défaut **600**).

Le `-timeout <t>` passé à Nuclei reste, lui, le timeout **par requête** (15 s),
distinct du temps mur du processus.

### 7.3 Nouvelles options CLI

| Option | Effet |
|---|---|
| *(par défaut)* | Nuclei/WPScan **auto-activés** s'ils sont détectés sur le PATH |
| `--no-nuclei` / `--no-wpscan` | couper une intégration pour ce run |
| `--nuclei-bin CHEMIN` / `--wpscan-bin CHEMIN` | binaire explicite (sinon PATH) |
| `--nuclei-args "…"` / `--wpscan-args "…"` | **pass-through** d'arguments natifs (templates, sévérités, etc.) → c'est ce qui rend l'intégration « complète » |
| `--nuclei-timeout S` / `--wpscan-timeout S` | temps mur max du processus (défauts 300 / 600 s) |
| `--integration-workers N` | processus Nuclei/WPScan simultanés max (défaut 4) |
| `--wpscan-api-token JETON` | jeton WPVulnDB (sinon `$WPSCAN_API_TOKEN`) ; sans lui, énumération seule |

- `--nuclei-args`/`--wpscan-args` sont découpés avec `shlex.split` (POSIX) et
  concaténés **après** les arguments de base ; aucun `shell=True`.
- Quand Nuclei **s'auto-active** (binaire détecté), un **avertissement** part sur
  stderr : « Nuclei effectue des tests ACTIFS sur la cible (au-delà du GET/HEAD
  lecture seule). » L'autorisation reste `--i-own-these-assets` (déjà exigée).

### 7.4 Invocations de base (le pass-through complète)

- **Nuclei** : `nuclei -jsonl -silent -duc -timeout <t> -u <root>` (+ `--nuclei-args`).
  Cadence : si `--delay` > 0, ajouter `-rate-limit` dérivé. Sortie **JSONL**, une
  vulnérabilité par ligne.
- **WPScan** : `wpscan --url <root> --format json --no-banner [--api-token …]`
  (+ `--wpscan-args`). Cadence : `--throttle <ms>` dérivé de `--delay`.

### 7.5 Normalisation en `Finding`

Catégorie **`vuln`** (nouveau libellé ; `report.py` ne groupe pas par catégorie,
seul `severity` compte — vérifié). `confidence = "high"` (résultat d'un outil dédié).

- **Nuclei (JSONL)** : par ligne →
  `Finding(rule=f"NUCLEI:{template-id}", severity=MAP(info.severity), confidence="high",
  category="vuln", title=info.name, source=matched-at|host, provider="nuclei")`.
  Carte de sévérité : `critical→CRITICAL, high→HIGH, medium→MEDIUM, low→LOW,
  info/unknown→INFO`.
  **A3** : on n'utilise **que** `template-id`, `info.name`, `matched-at`, `host`.
  On ne recopie **jamais** `extracted-results` / `matched` (données capturées
  possiblement sensibles) dans un champ de Finding.
- **WPScan (JSON)** : parcourir `version` (obsolète → finding), `main_theme` et
  `plugins[*]`/`themes[*]` → une entrée par `vulnerabilities[*]`
  (`rule="WPSCAN:VULN"`, titre = titre de la vuln + réfs CVE, sévérité depuis le
  CVSS si présent sinon HIGH), `interesting_findings[*]` (config backups, db
  exports → exposure), `users` énuméré → INFO. Pas de valeurs sensibles recopiées.

Le `dedupe` groupe par `(rule, provider, title)` : les templates Nuclei ayant des
règles distinctes ne fusionnent pas à tort ; un même template vu sur plusieurs
emplacements d'un hôte est regroupé, comme pour les secrets.

### 7.6 Gestion d'erreurs

- Binaire introuvable → `errors.append("nuclei introuvable sur le PATH — installez-le ou passez --nuclei-bin")`, passe ignorée.
- JSON/JSONL invalide, code non nul → fin de `stderr` (tronquée) ajoutée aux
  `errors`, les lignes valides déjà parsées sont conservées.
- Timeout du sous-processus → tué, erreur, scan poursuivi.

### 7.7 Dump texte des secrets en clair dans `resultats/`

Demande utilisateur : quand des secrets sont détectés, écrire un fichier `.txt`
**bien structuré**, **valeurs en clair**, dans le dossier de résultats.

- **Déclenchement** : automatiquement avec `--out-dir` (le workflow `resultats/<ts>/`
  de `scan.sh`/`scan.bat`), dès qu'au moins un secret est révélé. Fichier
  **`secrets-en-clair.txt`**, à côté de `rapport.html/.json/.sarif`.
- **Contenu** : réutilise `_cleartext_report(reveal)` (déjà en place) → sections
  « /!\ VRAIS SECRETS À TRAITER » puis « jetons publics », regroupées, avec
  emplacement(s) et contexte. Structure cohérente avec `--show-secrets` et le coffre.
- **Implique** de collecter `reveal` dès que `--out-dir` est utilisé (aujourd'hui
  `reveal` n'est collecté qu'avec `--check-live`/`--show-secrets`/`--vault`).
- **Garde-fous** (exception assumée à l'invariant « pas de secret en clair sur
  disque », au même titre que le coffre) :
  - en-tête d'avertissement en tête de fichier (« contient des secrets EN CLAIR —
    ne pas partager, ne pas committer ») ;
  - permissions **0600** sur POSIX (best-effort sous Windows) ;
  - écriture **atomique** (`.tmp` puis `os.replace`), comme les autres rapports ;
  - `/resultats/` est déjà dans `.gitignore` (vérifié) → pas de commit accidentel ;
  - option **`--no-cleartext-file`** pour désactiver ponctuellement ; le coffre
    chiffré `--vault` reste l'alternative sûre, mentionnée dans le README ;
  - **avertissement stderr** à l'écriture (comme pour le coffre).

Le fichier contient aussi, le cas échéant, les secrets normalisés depuis Nuclei/WPScan
uniquement s'ils exposent une valeur — or, par D3, ces outils **n'alimentent pas**
`reveal` en v1 : `secrets-en-clair.txt` ne contient donc que les secrets des
détecteurs natifs. (Les vulnérabilités Nuclei/WPScan restent dans les rapports
structurés, pas dans ce fichier.)

## 8. Tests (TDD, zéro réseau)

Nouveaux tests mockés (le sous-processus est remplacé par un runner qui renvoie des
**fixtures** commitées) :

- `test_nuclei.py` : JSONL d'exemple → Findings attendus (sévérité/titre/source) ;
  une ligne avec `extracted-results` contenant un faux jeton → **le jeton n'apparaît
  dans aucun champ** (anti-A3).
- `test_wpscan.py` : JSON d'exemple (plugin vulnérable + CVE + users) → Findings
  attendus, mapping CVSS→sévérité.
- `test_integrations_missing_binary.py` : `shutil.which` renvoie `None` → erreur
  propre, aucun finding, pas de plantage (G4).
- `test_integrations_wiring.py` : runner monkeypatché → bout-en-bout, les findings
  importés apparaissent dans le rapport, le dédoublonnage/`--fail-on` fonctionnent.
- Non-régression : suite actuelle **inchangée** quand `--nuclei`/`--wpscan` absents.

## 9. Documentation

- README : nouvelle section « Outils externes : Nuclei & WPScan » — **installation
  (prérequis)**, auto-activation dès qu'ils sont présents, flags, **caveat tests
  actifs de Nuclei**, jeton WPVulnDB pour WPScan, et le fait que le cœur natif de
  secrets reste lecture seule. `scan.sh`/`scan.bat` : rappeler l'installation si un
  binaire manque.
- ROADMAP : consigner le chantier comme **extension clôturée** explicitement hors
  des « contraintes invariantes » du cœur.
- Nettoyage incident : supprimer les fichiers parasites `NUL` et `ck_err.txt`.

## 10. Laissé au développeur (détails sans impact sur ce qui est construit)

- Noms de champs exacts selon la **version installée** de Nuclei/WPScan : le
  normaliseur doit tolérer les variantes (champs manquants → valeur par défaut).
- Mapping exact `--delay` → `-rate-limit` (Nuclei) / `--throttle` (WPScan).
- Forme exacte de la carte CVSS→sévérité côté WPScan.

## 11. Décisions prises par défaut (à corriger si besoin)

- **D1** — **Auto-activées si les binaires sont présents**, exécutées **pendant** le
  scan (§6 A, §7.2). Nuclei/WPScan sont un **prérequis à installer** ; s'ils manquent
  malgré tout, repli propre (avertissement, scan natif identique à aujourd'hui).
  *(choix utilisateur : auto + installation obligatoire)*
- **D2** — **Pass-through total** de `--nuclei-args`/`--wpscan-args` : **aucun filtre**,
  brute-force WPScan inclus. L'invocation de base ne l'ajoute pas, mais ne le bloque
  pas. Garde-fou = confirmation de propriété. *(choix utilisateur)*
- **D3** — Valeurs capturées par les extracteurs Nuclei **non exposées** en v1
  (sécurité d'abord). On pourra, plus tard, les router vers `--show-secrets`.
- **D4** — Catégorie `vuln` pour ces findings ; sévérité mappée sur l'échelle
  existante.
- **D5** — Timeouts de sous-processus **dédiés** (300 s / 600 s), distincts du
  `--timeout` HTTP (§7.2bis). *(mon choix)*
- **D6** — Concurrence des sous-processus **bornée** par `--integration-workers`
  (défaut 4), indépendante de `--workers` (§7.2). *(mon choix)*
- **D7** — **`secrets-en-clair.txt`** écrit dans `--out-dir` automatiquement quand des
  secrets sont trouvés, via `_cleartext_report`, avec garde-fous (en-tête, 0600,
  atomique, `--no-cleartext-file`). Exception assumée, parallèle au coffre (§7.7).
  *(choix utilisateur)*
