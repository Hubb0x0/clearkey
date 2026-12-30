# Feuille de route clearkey — vers 10/10

> Ce document consigne les améliorations, leur priorité et leurs critères
> d'acceptation.
>
> **État : les 5 chantiers (#1→#5) sont livrés et couverts par des tests.**
> #1 regroupement par secret · #2 gravité contextuelle · #3 corpus +
> précision/rappel en CI (plancher 0,95) · #4 `--baseline` (diff) · #5
> `docs/DETECTEURS.md`. Voir ce dernier pour la portée et les limites par détecteur.
>
> **Extension (hors cœur) : intégrations Nuclei, WPScan & TruffleHog — livrée.**
> Lancées *pendant* la recherche de secrets, auto-activées si les binaires sont
> présents, résultats repliés dans le rapport (findings `vuln` pour Nuclei/WPScan,
> `secret` pour TruffleHog). Volontairement **hors des « contraintes
> invariantes »** ci-dessous : elles exécutent des binaires externes et font des
> **tests actifs** (Nuclei/WPScan au-delà du GET/HEAD ; vérification TruffleHog =
> appels sortants aux fournisseurs). TruffleHog scanne le **contenu récupéré** via
> un dossier temporaire borné, supprimé en fin de scan. Fencing : auto-off si
> absents, bornées (`--integration-workers`, timeouts), actifs à soi, et aucune
> valeur de secret capturée (Nuclei `extracted-results`, TruffleHog `Raw`) n'est
> recopiée. Le dump `secrets-en-clair.txt` (opt-out `--no-cleartext-file`) est un
> canal en clair assumé, parallèle au coffre.

## Principe directeur

Le vrai « 10/10 » n'est pas l'outil qui détecte **le plus**, mais celui dont on
peut **faire confiance aux résultats**. On privilégie donc, dans l'ordre :
**précision de détection → intelligence contextuelle → validation indépendante**.

> Un outil qui trouve 500 secrets dont 200 faux positifs vaut moins qu'un outil
> qui en trouve 300 fiables.

## Contraintes invariantes (à respecter pour CHAQUE chantier)

- **100 % stdlib** (pas de dépendance externe ; urllib, re, json, asyncio…).
- **Externe, lecture seule, actifs à soi** (consentement `--i-own-these-assets`).
- **Aucune valeur de secret** dans un Finding ni un rapport ; valeurs en clair
  uniquement dans le canal écran `reveal` (`--show-secrets`).
- `--check-live` reste lecture seule et ne tente **jamais** un login SMTP.
- Chaque chantier arrive avec des **tests mockés** (zéro réseau) et garde la
  suite verte ; compatibilité Python 3.9+.

## État des lieux — déjà en place (ne pas refaire)

| Idée proposée | Réalité clearkey |
|---|---|
| Masquage systématique des secrets | ✅ cœur du design (aucune valeur dans les rapports) |
| Formats / fournisseurs supplémentaires | ✅ mail/sms/db/oauth + ~11 formats ; rendements décroissants |
| Vérification sûre (clé active / révoquée) | ✅ `--check-live`, 11 validateurs lecture seule |
| Export compatible outils sécu | ✅ SARIF + JSON + JUnit |
| Déduplication | ⚠️ `dedupe()` existe mais **incomplet** → chantier #1 |
| Grandes listes (dizaines de milliers d'URL) | ✅ `--by-host`, `--pages`, `--async`, avancement live |
| Robustesse (anti-gel, encodage console) | ✅ backtracking catastrophique éliminé ; cp1252 géré |

---

## Chantiers prioritaires

### #1 — Regroupement par secret (pas par page)  · priorité : **critique**

**Problème.** Sur une grande liste, un même secret vu sur N pages produit N
findings (ex. `TINYMCE_API_KEY` : 9 findings = 1 seul secret sur 9 URL).

**Objectif.** Collapser en **un finding par secret**, avec la **liste des
emplacements** (`sources: [...]`, et un compteur). Clé de regroupement :
`(rule, provider, nom de clé)` — jamais la valeur.

**Approche.** Étendre `model.dedupe()` / le rendu : un Finding porte déjà `also`
(déduplication) ; généraliser en `locations: list[str]` + `occurrences: int`.
Adapter les 5 formats (table : « vu sur N emplacements » ; json : liste).

**Critères d'acceptation.**
- Une entrée par secret distinct ; `occurrences` et `locations` corrects.
- Aucune valeur dans la clé de regroupement.
- Test : 9 pages, 1 clé → 1 finding, 9 locations.

**Effort.** Faible/moyen. **Gain.** Immédiat et visible sur les rapports 63k.

### #2 — Gravité contextuelle  · priorité : **haute**

**Problème.** Une clé **publique par conception** (TinyMCE, reCAPTCHA site key,
Mapbox `pk.`, Google `AIza`, Stripe `pk_`) est aujourd'hui `HIGH` comme un `.env`
SMTP exposé. La sévérité n'est donc pas « de confiance ».

**Objectif.** Calibrer la sévérité selon le **contexte réel** :
- clé client-side/publique → `LOW`/`INFO` (« publique par conception ») ;
- secret **validé vivant** (`--check-live`) **dans un fichier exposé** → `CRITICAL` ;
- secret haute valeur non validé → `HIGH` ; nom+contexte → `MEDIUM`.

**Approche.** Table « nature » par règle/fournisseur (public vs sensible) +
règle de montée en gravité quand `status=active` **et** emplacement = fichier
exposé. Ne change pas la détection, seulement le score.

**Critères d'acceptation.**
- Les clés publiques connues ne ressortent plus en HIGH.
- Un secret live dans un `.env` exposé ressort en CRITICAL.
- Tests de sévérité par cas.

**Effort.** Moyen. **Gain.** Sévérité exploitable pour trier/`--fail-on`.

### #3 — Corpus de référence + métriques précision/rappel  · priorité : **critique**

**Problème.** Les tests sont unitaires et mockés : ils prouvent le comportement,
pas la **fiabilité mesurée**. Sans chiffre, « 10/10 » reste une opinion.

**Objectif.** Un **jeu de données étiqueté** (fixtures) :
- vrais positifs : secrets factices réalistes (fragmentés en source) ;
- leurres anti-FP : clés d'exemple, `sk_test_…`, domaines `example.com`,
  valeurs gabarit, clés publiques.
Et un harnais qui calcule **précision / rappel / F1** à chaque exécution, avec
un **seuil minimal en CI** (non-régression chiffrée).

**Approche.** `tests/corpus/` (fichiers étiquetés) + `tests/test_metrics.py`
qui scanne le corpus hors ligne et compare aux étiquettes attendues.

**Critères d'acceptation.**
- Rapport précision/rappel reproductible, sans réseau.
- Seuils plancher en CI (ex. précision ≥ 0,95 sur le corpus).
- Ajout d'un FP connu = ajout d'un cas au corpus.

**Effort.** Moyen. **Gain.** C'est **le** levier « confiance » (8,5 → ~9,7).

### #4 — Mode diff / baseline  · priorité : **moyenne**

**Objectif.** Comparer deux rapports JSON (`--baseline rapport.json`) → marquer
chaque finding `nouveau` / `inchangé` / `corrigé`. Couvre « historique » et
« analyse temporelle » **sans** base de données ni état (l'historique vit dans
git/CI/SARIF).

**Critères d'acceptation.** Diff déterministe par clé de regroupement (#1) ;
sortie exploitable en CI (échec si « nouveau » critique).

**Effort.** Faible/moyen (dépend de #1). **Gain.** Suivi des corrections.

### #5 — Documentation des limites par détecteur  · priorité : **moyenne (cheap)**

**Objectif.** Un tableau « ce que chaque détecteur attrape / rate / FP connus ».
Peu d'effort, forte crédibilité (transparence = confiance).

**Critères d'acceptation.** Une ligne par règle dans `README`/`docs/` ;
mise à jour quand un détecteur change.

---

## Hors périmètre (scope creep assumé)

| Idée | Pourquoi on ne la fait pas (pour l'instant) |
|---|---|
| Dashboard / UI dédiée | SARIF s'intègre déjà aux outils sécu ; une UI déporte l'effort hors du cœur |
| Base d'historique / persistance | Transformerait un CLI net en service à état ; le mode diff (#4) couvre le besoin |
| Toujours plus de formats | Rendement décroissant vs. la fiabilité (priorité #1–#3) |

## Ordre conseillé

**#1 (regroupement) → #2 (gravité contextuelle) → #3 (corpus + métriques)**,
puis **#5** (doc des limites) et **#4** (diff). Les trois premiers sont les
« trois chantiers » clés — précision, contexte, validation — et sont tous
**bornés, testables, sans dépendance**.

## Notation cible

| Jalon | Note visée |
|---|---|
| clearkey actuel | 8,5/10 |
| + #1 #2 (détection + contexte fiables) | ~9,3/10 |
| + #3 (tests indépendants chiffrés) | ~9,7/10 |
| + #4 #5 (mature, documenté, suivi) | 10/10 |

---

## Annexe — analyse source (7 axes)

| Axe | Amélioration attendue | Priorité | Couverture par les chantiers |
|---|---|---|---|
| 1. Détection | Réduire FP et secrets manqués | Critique | #2, #3 |
| 2. Couverture | Élargir formats/fournisseurs | Haute | ✅ en grande partie |
| 3. Validation | Vérifier sans exposer | Critique | ✅ `--check-live` + #3 |
| 4. Historique | Comparer versions/expositions | Haute | #4 |
| 5. Analyse | Contextualiser la gravité | Haute | #2 |
| 6. Fiabilité | Tests réels, reproductibles | Critique | #3 |
| 7. Interface | Rapports exploitables | Moyenne | ✅ SARIF/JSON/HTML + #1 |
