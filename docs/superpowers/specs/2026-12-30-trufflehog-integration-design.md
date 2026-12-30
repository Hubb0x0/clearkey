# Intégration TruffleHog — conception

**Date :** 2026-12-30
**Statut :** approuvée (en chat) — exécution en cours.

## Intention

Ajouter TruffleHog comme 3ᵉ outil externe (après Nuclei et WPScan) pour élargir la
détection de secrets dans le contenu que clearkey récupère déjà : ~800 détecteurs,
vérification « valide/mort » pour des centaines de providers, filtre
`--only-verified` (anti-faux-positifs), et décodage base64/hex avant scan.

## Contrainte structurante

TruffleHog **ne scanne pas une URL live** (modes : `git`, `filesystem`, `github`,
`s3`, `stdin`…). Contrairement à Nuclei/WPScan (qui refont leurs propres requêtes
sur l'URL), TruffleHog doit recevoir une **source locale**. On lui donne donc le
contenu que clearkey a déjà récupéré, via un « content sink ».

## Approche retenue (option B — contenu récupéré)

1. **ContentSink** : quand TruffleHog est actif, un dossier temporaire sécurisé
   (0700) est créé pour le run. Chaque blob récupéré (HTML/JS/config/archive) y est
   écrit **une fois** (déduplication par hash SHA-1 du contenu), avec un **manifeste**
   hash→URL(s) d'origine. Bornes : au plus `MAX_FILES` fichiers et `MAX_BYTES`
   octets (pour les grandes listes). Nettoyé en `finally` en fin de scan.
2. **Passe TruffleHog** : APRÈS la collecte (le sink est rempli pendant le scan),
   `trufflehog filesystem <dir> --json [--only-verified] [args]` est lancé une fois,
   borné par `--integration-workers` (ici une seule invocation), avec son propre
   timeout. La vérification des secrets (appels sortants en lecture seule) est
   **active par défaut** — c'est la valeur de TruffleHog, assumée comme Nuclei/WPScan.
3. **Normalisation** : chaque résultat JSONL → `Finding` ; `DetectorName`→provider,
   `Verified:true`→severity CRITICAL + status actif, sinon HIGH ; `source` = l'URL
   d'origine retrouvée via le manifeste (jamais le chemin temporaire). **La valeur du
   secret (`Raw`/`Redacted`) n'est JAMAIS recopiée** dans le Finding (invariant clearkey).

## Flags / Options

`--no-trufflehog`, `--trufflehog-bin`, `--trufflehog-args` (pass-through),
`--trufflehog-timeout` (défaut 600 s), `--trufflehog-only-verified` (défaut off :
on garde la visibilité ; les vérifiées sont marquées CRITICAL).

## Fencing (hors cœur, comme Nuclei/WPScan)

Auto-activé si le binaire est présent (`--trufflehog-bin` sinon PATH). Écriture
disque **transitoire** (sink 0700, bornée, supprimée en `finally`). Vérification =
action active (appels sortants), réservée aux actifs à soi. Jamais de valeur de
secret dans un Finding ni un rapport structuré.

## Tests (TDD, suite verte à chaque étape)

- Sink : dédup par hash, bornes respectées, manifeste hash→URL, cleanup.
- parse : JSONL→Findings, Verified→CRITICAL, pas de fuite de `Raw`, file→URL via manifeste.
- run : délègue à runner.run_tool, tolère JSONL tronqué/partiel, ne lève jamais.
- Options/flags + resolve_binaries (trufflehog résolu / absent).
- Câblage scan + bulk : findings TruffleHog repliés ; sink nettoyé même sur exception.
