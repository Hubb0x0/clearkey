# Préréglage agressif `--aggressive` — conception

**Date :** 2026-12-30 · **Statut :** approuvé (en chat) — exécution.

## Intention

Un seul interrupteur qui pousse Nuclei et WPScan en mode offensif sur **ses
propres actifs**, sans retaper de longues chaînes `--nuclei-args`/`--wpscan-args`.

## Décision : opt-in, pas défaut-on

`--aggressive` est explicite. clearkey reste **lecture seule par défaut** : on
n'active jamais silencieusement des attaques actives à chaque exécution (risque
d'attaquer une cible visée par erreur). Un seul mot (`--aggressive`) active tout.

## Ce que `--aggressive` active

- **Nuclei** (ajouté à l'argv, avant les `--nuclei-args` de l'utilisateur) :
  `-dast -fuzzing-mode multiple -fuzzing-type replace -tags intrusive,default-login`.
  → fuzzing/DAST (SQLi/XSS/SSTI via templates DAST), sondes intrusives, essais
  d'identifiants par défaut. L'OOB (Interactsh) est déjà actif par défaut dans
  Nuclei ; serveur self-hosted via `--nuclei-args "-iserver … -itoken …"`.
- **WPScan** (ajouté à l'argv) : `--enumerate vp,vt,tt,cb,dbe,u,m
  --plugins-detection aggressive`. Brute force **seulement si** une wordlist est
  fournie : `--passwords <chemin> --usernames <users> --password-attack wp-login`.

## Flags

- `--aggressive` (opt-in global).
- `--wpscan-passwords CHEMIN` : wordlist de mots de passe (active le brute force).
- `--wpscan-usernames VAL` : comptes à forcer (défaut `admin`).
  (Méthode d'attaque wp-login par défaut ; autre méthode via `--wpscan-args`.)

## WPScan en Docker : wordlists

Le wrapper `C:\Users\Fisher\nuclei\wpscan.cmd` monte désormais
`%USERPROFILE%\wordlists` → `/wordlists` (lecture seule) dans le conteneur.
On passe donc `--wpscan-passwords /wordlists/xxx.txt`. Un dossier `~/wordlists`
avec une petite liste de départ est créé. (Changement machine, hors dépôt.)

## Invariants préservés

- Aucune valeur de secret dans les Findings/rapports structurés (inchangé).
- Sans `--aggressive` : comportement **identique** à aujourd'hui (aucun arg ajouté).
- Pass-through `--nuclei-args`/`--wpscan-args` toujours total et appliqué APRÈS
  le préréglage (l'utilisateur peut affiner/surcharger).
- stdlib-only ; argv liste ; jamais `shell=True`.

## Tests (TDD)

- nuclei.run : `--aggressive` → argv contient `-dast`/`-tags` ; sinon rien d'ajouté.
- wpscan.run : agressif sans wordlist → `--enumerate …`/`--plugins-detection
  aggressive`, pas de `--passwords` ; avec wordlist → `--passwords/--usernames/
  --password-attack`.
- cli : les 3 flags mappés sur Options.
