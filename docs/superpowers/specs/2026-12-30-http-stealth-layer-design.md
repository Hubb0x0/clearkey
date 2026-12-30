# Couche HTTP/furtivité globale (approche A) — conception

**Date :** 2026-12-30 · **Statut :** approuvé (en chat, « approche A ») — exécution.

## Intention

Des réglages HTTP et de furtivité qui s'appliquent au **tool entier** (requêtes
propres de clearkey + Nuclei + WPScan), pour gérer le volume face à un WAF et
contrôler l'identité des requêtes. Sur ses propres actifs.

Tout est déjà atteignable via `--nuclei-args`/`--wpscan-args` ; ici on en fait
des flags clearkey qui agissent aussi sur le cœur (qu'un WAF bloque tout autant).

## Flags (tous opt-in ; sans eux, comportement identique)

| Flag | Effet global |
|------|--------------|
| `--user-agent STR` | UA fixe pour cœur + Nuclei (`-H`) + WPScan (`--user-agent`) |
| `--random-user-agent` | clearkey choisit **un** UA navigateur réaliste au démarrage et l'applique partout |
| `--header "K: V"` (répétable) | en-tête ajouté : cœur + Nuclei (`-H`) + WPScan (`--headers`) |
| `--cookie "a=b; c=d"` | cookie : cœur (`Cookie:`) + Nuclei (`-H "Cookie: …"`) + WPScan (`--cookie-string`) |
| `--proxy URL` | proxy explicite : cœur (urllib ProxyHandler) + Nuclei (`-proxy`) + WPScan (`--proxy`) |
| `--insecure` | **désactive la vérif TLS** : cœur (contexte non vérifié) + WPScan (`--disable-tls-checks`). Défaut OFF. |
| `--stealth` | préréglage furtif (opposé d'`--aggressive`) : lenteur cœur + WPScan `--stealthy --detection-mode passive --plugins-detection passive` + Nuclei débit réduit |
| `--throttle MS` | délai mini entre requêtes : cœur (`delay=MS/1000`) + WPScan (`--throttle MS`) + Nuclei (`-rate-limit` dérivé) |

Options spécifiques WordPress (`--detection-mode`, `--plugins-detection`,
`--plugins-version-detection`, `--max-threads`, `--request-timeout`) : laissées
à `--wpscan-args` (pas de sens pour le trafic propre de clearkey).

## Cœur (`http.py`)

- `UA_POOL` : petite liste d'UA navigateurs réalistes (random-user-agent).
- `_effective_ua(opts)` : `user_agent` si donné, sinon un UA aléatoire si
  `random_user_agent`, sinon l'UA clearkey par défaut.
- `Http.__init__(..., ua=None, headers=None, cookie="", proxy="", )` : construit
  un jeu d'en-têtes de base (UA + headers + Cookie) utilisé par keep-alive ET
  urllib ; `proxy` force la voie urllib (ProxyHandler) ; un `context` non vérifié
  arrive via l'appelant quand `--insecure`.
- `Http.from_opts(opts)` : fabrique unique. `delay = throttle/1000` si throttle,
  sinon `1.0` si `stealth`, sinon `opts.delay`. Remplace les 3 constructions
  `Http(timeout, delay)` (scan.py, bulk.py ×2) et la découverte de sous-domaines.

## Nuclei / WPScan (`integrations/`)

Fonctions d'assemblage lues depuis `opts`, appliquées **indépendamment**
d'`--aggressive` (furtivité et agressif se composent) :
- Nuclei : `-H "User-Agent: …"`, `-H "<header>"`, `-H "Cookie: …"`, `-proxy`,
  `-rate-limit` (stealth/throttle).
- WPScan : `--user-agent`, `--headers`, `--cookie-string`, `--proxy`,
  `--disable-tls-checks`, `--throttle`, et stealth → `--stealthy
  --detection-mode passive --plugins-detection passive`.

## Invariants préservés

- Sans aucun de ces flags : argv et en-têtes **identiques** à aujourd'hui.
- Le cœur reste lecture seule (GET/HEAD). `--insecure` n'affaiblit le TLS que
  s'il est explicitement passé.
- stdlib-only ; argv liste ; jamais `shell=True` ; pass-through toujours appliqué
  APRÈS ces flags (surcharge possible).

## Tests (TDD)

- http : `_effective_ua` (fixe / aléatoire / défaut) ; `from_opts` pose délai
  (throttle, stealth, defaut) ; en-têtes de base incluent UA/cookie/extra ;
  `--insecure` → contexte non vérifié ; proxy → voie urllib.
- nuclei.run : UA/header/cookie/proxy/throttle présents ; absents par défaut.
- wpscan.run : UA/headers/cookie/proxy/disable-tls/throttle/stealth présents ;
  absents par défaut.
- cli : les flags mappés sur Options (`--header` répétable).
