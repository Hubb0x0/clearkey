# Nuclei + WPScan Integration — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lancer Nuclei et WPScan complets *pendant* la recherche de secrets (auto-activés s'ils sont installés), replier leurs résultats dans le rapport unifié, et écrire un `secrets-en-clair.txt` structuré dans le dossier de résultats — sans toucher au cœur stdlib existant.

**Architecture:** Nouveau paquet `clearkey/integrations/` (runner subprocess + un module par outil, avec une fonction de *parsing* pure et testable séparée du lancement). `scan.scan` lance la passe d'intégration **concurremment** au scan natif, bornée par un sémaphore dédié ; `bulk` fait de même par hôte. `cli` ajoute les flags, résout les binaires une fois, et écrit le dump en clair. Normalisation en `Finding` (catégorie `vuln`), aucun secret capturé exposé.

**Tech Stack:** Python 3.9+, stdlib uniquement (`subprocess`, `shutil`, `shlex`, `json`, `concurrent.futures`, `threading`, `asyncio`). Binaires externes `nuclei` (Go) et `wpscan` (Ruby) en prérequis runtime.

**Spec:** `docs/superpowers/specs/2026-12-29-nuclei-wpscan-integration-design.md`

## Global Constraints

- Python **>= 3.9** ; `pyproject.dependencies` reste **vide** (binaires = prérequis runtime, pas des paquets pip).
- `subprocess` **sans `shell=True`** ; arguments toujours en **liste** ; `--*-args` découpés par `shlex.split`.
- Aucune valeur de secret dans les Findings ni les rapports **structurés** (table/json/html/sarif/junit). Seul `secrets-en-clair.txt` (Task 7) et le coffre écrivent des valeurs.
- Nuclei/WPScan **n'alimentent jamais** `reveal` (pas de valeurs capturées exposées — D3).
- Portable **Windows + POSIX** (`shutil.which` gère `.exe` ; `os.chmod` best-effort).
- Un collecteur/intégrateur **ne lève jamais** : toute erreur part dans `errors`.
- Comportement actuel **inchangé** quand aucun binaire n'est présent et aucun nouveau flag n'est passé (suite de tests existante reste verte).
- Trailer de commit : terminer chaque message par `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

## Review Focus

- **Cible non-WordPress sous WPScan** : `wpscan.parse` doit renvoyer `[]` sans lever sur un JSON de non-WP ou vide. → test en Task 3.
- **JSON/JSONL tronqué** (processus tué au timeout) : les lignes/blocs valides sont conservés, le reste ignoré sans lever. → test en Task 2 et Task 3.
- **Champs manquants / schéma variant** selon la version du binaire : accès via `.get(...)` avec valeurs par défaut, jamais d'`KeyError`. → test en Task 2 et Task 3.
- **Fan-out de processus** : la passe d'intégration ne doit jamais lancer plus de `integration_workers` processus à la fois, même si `--workers` vaut 100. → test en Task 5.
- **`secrets-en-clair.txt` sans vrai secret** (uniquement jetons publics, ou `reveal` vide) : le fichier n'est écrit que si `reveal` est non vide ; son en-tête d'avertissement est toujours présent. → test en Task 7.

---

### Task 1: Runner subprocess (`integrations/runner.py`)

**Files:**
- Create: `clearkey/integrations/__init__.py`
- Create: `clearkey/integrations/runner.py`
- Test: `tests/test_integrations_runner.py`

**Interfaces:**
- Consumes: rien.
- Produces:
  - `resolve(name: str, override: str | None) -> str | None` — `override` s'il est non vide, sinon `shutil.which(name)`, sinon `None`.
  - `run_tool(argv: list[str], timeout: int) -> tuple[str, str | None]` — lance `subprocess.run(argv, capture_output=True, text=True, timeout=timeout)` ; renvoie `(stdout, None)` au succès, `(stdout, "<msg>")` si code non nul (msg = fin de stderr) ; `("", "<msg>")` sur `FileNotFoundError` ou `subprocess.TimeoutExpired`. **Ne lève jamais.**

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_integrations_runner.py
from clearkey.integrations import runner

def test_resolve_prefers_override(tmp_path):
    assert runner.resolve("nuclei", "C:/bin/nuclei.exe") == "C:/bin/nuclei.exe"

def test_resolve_none_when_absent(monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda n: None)
    assert runner.resolve("nuclei", None) is None

def test_run_tool_success(monkeypatch):
    class R: returncode = 0; stdout = "OUT"; stderr = ""
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: R())
    assert runner.run_tool(["x"], 5) == ("OUT", None)

def test_run_tool_missing_binary(monkeypatch):
    def boom(*a, **k): raise FileNotFoundError()
    monkeypatch.setattr(runner.subprocess, "run", boom)
    out, err = runner.run_tool(["x"], 5)
    assert out == "" and err and "introuvable" in err.lower()

def test_run_tool_timeout(monkeypatch):
    import subprocess as sp
    def boom(*a, **k): raise sp.TimeoutExpired(cmd="x", timeout=5)
    monkeypatch.setattr(runner.subprocess, "run", boom)
    out, err = runner.run_tool(["x"], 5)
    assert out == "" and err and "timeout" in err.lower()
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_integrations_runner.py -v`
Expected: FAIL (module `clearkey.integrations.runner` not found).

- [ ] **Step 3: Implement `resolve` and `run_tool` in `clearkey/integrations/runner.py`**

Use `shutil`, `subprocess`. On non-zero exit, build msg from the last ~500 chars of stderr. `__init__.py` may stay empty for now.

- [ ] **Step 4: Run to verify they pass**

Run: `python -m pytest tests/test_integrations_runner.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add clearkey/integrations/ tests/test_integrations_runner.py
git commit -m "feat(integrations): runner subprocess lecture seule, sans shell"
```

---

### Task 2: Nuclei — parsing + run (`integrations/nuclei.py`)

**Files:**
- Create: `clearkey/integrations/nuclei.py`
- Create: `tests/fixtures/nuclei_sample.jsonl`
- Test: `tests/test_nuclei.py`

**Interfaces:**
- Consumes: `runner.run_tool`, `model.Finding`.
- Produces:
  - `SEVERITY = {"critical":"CRITICAL","high":"HIGH","medium":"MEDIUM","low":"LOW","info":"INFO","unknown":"INFO"}`
  - `parse(stdout: str, root: str) -> list[Finding]` — une ligne JSONL = une vuln. Ignore les lignes vides/illisibles.
  - `run(root: str, opts) -> tuple[list[Finding], list[str]]` — construit `argv` et délègue à `runner.run_tool(argv, opts.nuclei_timeout)`, puis `parse`. Suppose `opts.nuclei_bin` non `None` (résolu en Task 4).

**Finding mapping (parse):** pour chaque objet `o` : `tid=o.get("template-id") or o.get("templateID") or "?"`, `info=o.get("info") or {}`, `name=info.get("name") or tid`, `sev=SEVERITY.get((info.get("severity") or "").lower(),"INFO")`, `loc=o.get("matched-at") or o.get("host") or root`. `Finding(f"NUCLEI:{tid}", sev, "high", "vuln", name, loc, provider="nuclei")`. **Ne lit jamais** `o["extracted-results"]` ni `o["matched"]`.

**argv (run):** `[opts.nuclei_bin, "-jsonl", "-silent", "-duc", "-timeout", str(opts.timeout), "-u", root] + shlex.split(opts.nuclei_args or "")`. Si `opts.delay>0`, ajouter un plafond de débit (ex. `-rate-limit`) — valeur au choix de l'implémenteur (§10 du spec).

- [ ] **Step 1: Create fixture `tests/fixtures/nuclei_sample.jsonl`**

Deux lignes JSON valides + une ligne tronquée. L'une porte `"extracted-results":["SG.FAKE.SECRET"]` (pour le test anti-fuite) :
```
{"template-id":"git-config","info":{"name":"Git Config Exposure","severity":"high"},"matched-at":"https://ex.com/.git/config"}
{"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"host":"ex.com","extracted-results":["SG.FAKE.SECRET"]}
{"template-id":"trunc
```

- [ ] **Step 2: Write the failing tests**

```python
# tests/test_nuclei.py
from clearkey.integrations import nuclei

def _fx():
    import pathlib
    return (pathlib.Path(__file__).parent / "fixtures" / "nuclei_sample.jsonl").read_text()

def test_parse_maps_severity_and_location():
    fs = nuclei.parse(_fx(), "https://ex.com")
    r = {f.rule: f for f in fs}
    assert r["NUCLEI:git-config"].severity == "HIGH"
    assert r["NUCLEI:git-config"].source.endswith("/.git/config")
    assert r["NUCLEI:tech-detect"].severity == "INFO"

def test_parse_tolerates_truncated_lines():
    assert len(nuclei.parse(_fx(), "https://ex.com")) == 2  # la 3e (tronquée) ignorée

def test_parse_never_leaks_extracted_values():
    for f in nuclei.parse(_fx(), "https://ex.com"):
        assert "FAKE.SECRET" not in (f.title + f.source + f.rule + f.provider)

def test_run_uses_runner(monkeypatch):
    monkeypatch.setattr(nuclei.runner, "run_tool", lambda argv, t: (_fx(), None))
    class O: nuclei_bin="nuclei"; nuclei_args=""; nuclei_timeout=300; timeout=15; delay=0.0
    fs, errs = nuclei.run("https://ex.com", O())
    assert any(f.rule == "NUCLEI:git-config" for f in fs) and errs == []
```

- [ ] **Step 3: Run to verify they fail** — `python -m pytest tests/test_nuclei.py -v` → FAIL.

- [ ] **Step 4: Implement `SEVERITY`, `parse`, `run` in `clearkey/integrations/nuclei.py`** (import `json`, `shlex`, `runner`, `..model.Finding`). `parse` fait `for line in stdout.splitlines(): try: o=json.loads(line) except: continue`.

- [ ] **Step 5: Run to verify they pass** — `python -m pytest tests/test_nuclei.py -v` → PASS.

- [ ] **Step 6: Commit**

```bash
git add clearkey/integrations/nuclei.py tests/test_nuclei.py tests/fixtures/nuclei_sample.jsonl
git commit -m "feat(integrations): Nuclei (parse JSONL + run), sans fuite d'extracteurs"
```

---

### Task 3: WPScan — parsing + run (`integrations/wpscan.py`)

**Files:**
- Create: `clearkey/integrations/wpscan.py`
- Create: `tests/fixtures/wpscan_sample.json`
- Test: `tests/test_wpscan.py`

**Interfaces:**
- Consumes: `runner.run_tool`, `model.Finding`.
- Produces:
  - `parse(stdout: str, root: str) -> list[Finding]` — tolère JSON invalide/vide/non-WP → `[]`.
  - `run(root: str, opts) -> tuple[list[Finding], list[str]]` — `argv` + `runner.run_tool(argv, opts.wpscan_timeout)` + `parse`.

**Finding mapping (parse):** `data=json.loads(stdout)` dans un `try/except → []`. Parcourir :
- `data.get("plugins",{})` et `data.get("themes",{})` (dicts), plus `data.get("main_theme")` : pour chaque composant, `comp.get("vulnerabilities",[])` → `Finding("WPSCAN:VULN", sev, "high", "vuln", titre, source, provider="WPScan")` où `titre=v.get("title")` + CVE de `v.get("references",{}).get("cve",[])`, `sev` depuis un CVSS si présent sinon `"HIGH"`, `source=f"{root} ({nom_composant})"`.
- `data.get("interesting_findings",[])` → `Finding("WPSCAN:EXPOSURE","MEDIUM","high","vuln", entry.get("to_s") or entry.get("type"), entry.get("url") or root, provider="WPScan")`.
- `data.get("users",{})` non vide → un `Finding("WPSCAN:USERS","INFO","high","vuln", f"{n} utilisateur(s) énumérable(s)", root, provider="WPScan")`.
- `argv = [opts.wpscan_bin, "--url", root, "--format", "json", "--no-banner"] + (["--api-token", tok] si tok) + shlex.split(opts.wpscan_args or "")` ; `tok = opts.wpscan_api_token or os.environ.get("WPSCAN_API_TOKEN")`.

- [ ] **Step 1: Create fixture `tests/fixtures/wpscan_sample.json`**

Un plugin vulnérable (avec CVE), un `interesting_findings`, deux `users` :
```json
{"plugins":{"contact-form-7":{"vulnerabilities":[{"title":"CF7 XSS","references":{"cve":["2024-1234"]}}]}},
 "interesting_findings":[{"type":"config_backup","to_s":"wp-config.php.bak","url":"https://ex.com/wp-config.php.bak"}],
 "users":{"admin":{},"editor":{}}}
```

- [ ] **Step 2: Write the failing tests**

```python
# tests/test_wpscan.py
import pathlib
from clearkey.integrations import wpscan

def _fx():
    return (pathlib.Path(__file__).parent / "fixtures" / "wpscan_sample.json").read_text()

def test_parse_plugin_vuln_with_cve():
    fs = wpscan.parse(_fx(), "https://ex.com")
    v = next(f for f in fs if f.rule == "WPSCAN:VULN")
    assert "CF7 XSS" in v.title and "2024-1234" in v.title and v.severity == "HIGH"

def test_parse_users_and_exposure():
    fs = wpscan.parse(_fx(), "https://ex.com")
    assert any(f.rule == "WPSCAN:USERS" for f in fs)
    assert any(f.rule == "WPSCAN:EXPOSURE" for f in fs)

def test_parse_non_wordpress_is_empty():
    assert wpscan.parse('{"not":"wp"}', "https://ex.com") == []
    assert wpscan.parse("", "https://ex.com") == []
    assert wpscan.parse("garbage{", "https://ex.com") == []
```

- [ ] **Step 3: Run to verify they fail** — FAIL.
- [ ] **Step 4: Implement `parse`, `run` in `clearkey/integrations/wpscan.py`** (import `json`, `os`, `shlex`, `runner`, `..model.Finding`).
- [ ] **Step 5: Run to verify they pass** — PASS.
- [ ] **Step 6: Commit**

```bash
git add clearkey/integrations/wpscan.py tests/test_wpscan.py tests/fixtures/wpscan_sample.json
git commit -m "feat(integrations): WPScan (parse JSON + run), tolère non-WordPress"
```

---

### Task 4: Options + flags CLI + résolution des binaires

**Files:**
- Modify: `clearkey/scan.py` (dataclass `Options`)
- Modify: `clearkey/cli.py` (`build_parser`, `main`)
- Modify: `clearkey/integrations/__init__.py`
- Test: `tests/test_integrations_cli.py`

**Interfaces:**
- Produces sur `Options` (nouveaux champs, défauts) : `nuclei: bool = True`, `wpscan: bool = True`, `nuclei_bin: str | None = None`, `wpscan_bin: str | None = None`, `nuclei_args: str = ""`, `wpscan_args: str = ""`, `nuclei_timeout: int = 300`, `wpscan_timeout: int = 600`, `integration_workers: int = 4`, `wpscan_api_token: str = ""`. (Le `.txt` en clair est piloté par `args.no_cleartext_file` dans `cli.main`, pas par `Options`.)
- Produces dans `integrations/__init__.py` : `resolve_binaries(opts, emit=print) -> None` — pour chaque outil activé (`opts.nuclei`/`opts.wpscan` et non `--no-*`), remplace `opts.nuclei_bin`/`opts.wpscan_bin` par `runner.resolve(name, override)` ; émet **une** ligne stderr si activé-mais-absent, et une ligne « tests actifs » quand Nuclei est résolu.
- Nouveaux flags (`build_parser`) : `--no-nuclei`/`--no-wpscan` (`store_true`), `--nuclei-bin`/`--wpscan-bin`, `--nuclei-args`/`--wpscan-args`, `--nuclei-timeout`(int)/`--wpscan-timeout`(int), `--integration-workers`(int, défaut 4), `--wpscan-api-token`, `--no-cleartext-file` (`store_true`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_integrations_cli.py
from clearkey.cli import build_parser
from clearkey.scan import Options
from clearkey.integrations import resolve_binaries

def test_parser_has_new_flags():
    a = build_parser().parse_args(["ex.com","--no-nuclei","--wpscan-args","-e vp","--integration-workers","2"])
    assert a.no_nuclei and a.wpscan_args == "-e vp" and a.integration_workers == 2

def test_resolve_sets_none_when_absent(monkeypatch):
    import clearkey.integrations as I
    monkeypatch.setattr(I.runner, "resolve", lambda n, o: None)
    o = Options(); msgs=[]
    resolve_binaries(o, emit=msgs.append)
    assert o.nuclei_bin is None and o.wpscan_bin is None
    assert any("nuclei" in m.lower() for m in msgs)

def test_resolve_warns_active_when_nuclei_present(monkeypatch):
    import clearkey.integrations as I
    monkeypatch.setattr(I.runner, "resolve", lambda n, o: "/usr/bin/"+n)
    o = Options(); msgs=[]
    resolve_binaries(o, emit=msgs.append)
    assert o.nuclei_bin and any("actif" in m.lower() for m in msgs)
```

- [ ] **Step 2: Run to verify they fail** — FAIL.
- [ ] **Step 3: Add the `Options` fields** (`clearkey/scan.py`), the flags (`build_parser`), and `resolve_binaries` (`integrations/__init__.py`). In `main`, map `args.no_nuclei → opts.nuclei=False`, etc., set the `*_args`/`*_timeout`/`integration_workers`/`wpscan_api_token`/bins, then call `resolve_binaries(opts, emit=lambda m: print(m, file=sys.stderr))` **after** ownership confirmation and before the scan. `Options.fast(...)` passes the same kwargs through (already uses `**kw`).
- [ ] **Step 4: Run to verify they pass** — PASS. Also run full suite `python -m pytest -q` → still green.
- [ ] **Step 5: Commit**

```bash
git add clearkey/scan.py clearkey/cli.py clearkey/integrations/__init__.py tests/test_integrations_cli.py
git commit -m "feat(cli): flags Nuclei/WPScan + résolution des binaires et avertissement actif"
```

---

### Task 5: Passe d'intégration concurrente dans `scan.scan`

**Files:**
- Modify: `clearkey/scan.py`
- Test: `tests/test_integrations_scan.py`

**Interfaces:**
- Consumes: `nuclei.run`, `wpscan.run`, `bulk.hosts`.
- Produces : `run_integrations(roots: list[str], opts, progress=None) -> tuple[list[Finding], list[str]]` — pour chaque `(root, outil activé avec bin résolu)`, soumet à un `ThreadPoolExecutor(max_workers=opts.integration_workers)` ; agrège. **Appelée depuis `scan`** : les jobs d'intégration sont soumis **avant** la boucle native (donc tournent *pendant*), résultats collectés après, fusionnés avant `dedupe`. `roots` = racines distinctes via `bulk.hosts(urls)`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_integrations_scan.py
import clearkey.scan as S
from clearkey.model import Finding

def _fake(root, opts): return ([Finding("NUCLEI:x","HIGH","high","vuln","X",root,provider="nuclei")], [])

def test_scan_folds_integration_findings(monkeypatch):
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [("nuclei", _fake)])  # helper listant (nom, run)
    o = S.Options(nuclei_bin="nuclei", wpscan=False, do_wayback=False, do_buckets=False, deep=False)
    # pas de réseau : la page d'accueil échoue, mais l'intégration doit apparaître
    findings, errors, _ = S.scan(["https://ex.invalid"], o)
    assert any(f.rule == "NUCLEI:x" for f in findings)

def test_run_integrations_bounded(monkeypatch):
    import threading
    live = {"n":0,"max":0}; lock = threading.Lock()
    def slow(root, opts):
        with lock:
            live["n"]+=1; live["max"]=max(live["max"],live["n"])
        import time; time.sleep(0.05)
        with lock: live["n"]-=1
        return ([], [])
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [("nuclei", slow)])
    o = S.Options(nuclei_bin="nuclei", wpscan=False, integration_workers=2)
    S.run_integrations([f"https://h{i}.ex" for i in range(10)], o)
    assert live["max"] <= 2
```

- [ ] **Step 2: Run to verify they fail** — FAIL.
- [ ] **Step 3: Implement `_integration_tools(opts)` (returns `[(name, module.run), …]` for enabled tools whose `*_bin` is set), `run_integrations`, and wire both into `scan`** so integration jobs are submitted up-front and joined before `dedupe`. Emit a `progress({"kind":"source","name":"nuclei"/"wpscan",...})`-style event if `progress` given (optional).
- [ ] **Step 4: Run to verify they pass** — PASS; full suite green.
- [ ] **Step 5: Commit**

```bash
git add clearkey/scan.py tests/test_integrations_scan.py
git commit -m "feat(scan): passe Nuclei/WPScan concurrente, par hôte, bornée"
```

---

### Task 6: Intégration en mode `--pages` (`bulk`)

**Files:**
- Modify: `clearkey/bulk.py`
- Test: `tests/test_integrations_bulk.py`

**Interfaces:**
- Consumes: `scan._integration_tools`, `scan.run_integrations`.
- Produces : dans `do_host` (moteurs threads **et** asyncio), après la boucle de pages, un appel aux intégrations sur `f"{scheme}://{host}"`, **borné par un sémaphore partagé** `threading.Semaphore(opts.integration_workers)` créé une fois par run (acquis autour de l'appel ; en asyncio via `asyncio.to_thread`). Findings ajoutés à la liste partagée sous le même `lock`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_integrations_bulk.py
import clearkey.scan as S, clearkey.bulk as B
from clearkey.model import Finding

def test_pages_mode_folds_integration(monkeypatch):
    monkeypatch.setattr(S, "_integration_tools", lambda opts: [("nuclei",
        lambda root, opts: ([Finding("NUCLEI:x","HIGH","high","vuln","X",root,provider="nuclei")], []))])
    monkeypatch.setattr(B, "_scan_page", lambda cli, url, reveal: ([], []))  # pas de réseau
    o = S.Options(nuclei_bin="nuclei", wpscan=False)
    findings, errors, _ = B.scan_pages(["https://ex.com/a","https://ex.com/b"], o,
                                       client_factory=lambda: object())
    assert any(f.rule == "NUCLEI:x" for f in findings)
```

- [ ] **Step 2: Run to verify it fails** — FAIL.
- [ ] **Step 3: Implement the per-host integration call in `scan_pages` and `scan_pages_async`**, gated by `_integration_tools(opts)` non-empty, sharing one semaphore. Emit `host_extra`-style progress if desired.
- [ ] **Step 4: Run to verify it passes** — PASS; full suite green.
- [ ] **Step 5: Commit**

```bash
git add clearkey/bulk.py tests/test_integrations_bulk.py
git commit -m "feat(bulk): Nuclei/WPScan par hôte en mode --pages (threads + async)"
```

---

### Task 7: Dump `secrets-en-clair.txt` dans `--out-dir`

**Files:**
- Modify: `clearkey/cli.py`
- Test: `tests/test_cleartext_file.py`

**Interfaces:**
- Consumes: `cli._cleartext_report` (existant).
- Produces : `_write_cleartext_file(out_dir: str, reveal: list) -> str | None` — si `reveal` vide → `None` (rien écrit) ; sinon écrit `out_dir/secrets-en-clair.txt` = en-tête d'avertissement + `_cleartext_report(reveal)`, **atomique** (`.tmp` → `os.replace`), `os.chmod(path, 0o600)` best-effort. Renvoie le chemin.
- Câblage `main` : (a) collecter `reveal` aussi quand `args.out_dir and not args.no_cleartext_file` (étendre la ligne `reveal = [] if (...) else None`) ; (b) dans la branche `--out-dir`, après l'écriture finale des rapports, appeler `_write_cleartext_file` si `not args.no_cleartext_file`, et imprimer un avertissement stderr avec le chemin.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_cleartext_file.py
import os, pathlib
from clearkey.cli import _write_cleartext_file

def test_writes_structured_file_with_header(tmp_path):
    reveal = [("app.js", 'k="SG.REAL.SECRET"', [], "HIGH", "SendGrid", "clé")]
    p = _write_cleartext_file(str(tmp_path), reveal)
    txt = pathlib.Path(p).read_text(encoding="utf-8")
    assert "EN CLAIR" in txt and "SG.REAL.SECRET" in txt and "VRAIS SECRETS" in txt

def test_no_file_when_reveal_empty(tmp_path):
    assert _write_cleartext_file(str(tmp_path), []) is None
    assert not (tmp_path / "secrets-en-clair.txt").exists()

def test_permissions_posix(tmp_path):
    if os.name != "posix": return
    p = _write_cleartext_file(str(tmp_path), [("s","line",[],"HIGH","","t")])
    assert (os.stat(p).st_mode & 0o777) == 0o600
```

- [ ] **Step 2: Run to verify they fail** — FAIL.
- [ ] **Step 3: Implement `_write_cleartext_file` and wire it into `main`** (reveal collection + call in the `--out-dir` branch).
- [ ] **Step 4: Run to verify they pass** — PASS; full suite green.
- [ ] **Step 5: Commit**

```bash
git add clearkey/cli.py tests/test_cleartext_file.py
git commit -m "feat(cli): secrets-en-clair.txt structuré dans resultats (0600, atomique, opt-out)"
```

---

### Task 8: Documentation + nettoyage

**Files:**
- Modify: `README.md`, `ROADMAP.md`
- Modify: `scan.sh`, `scan.bat` (rappel d'installation si binaire absent)
- Delete: `NUL`, `ck_err.txt`

- [ ] **Step 1: README** — section « Outils externes : Nuclei & WPScan » (installation = prérequis, auto-activation, flags du tableau, caveat tests actifs, `--wpscan-api-token`/`$WPSCAN_API_TOKEN`, `secrets-en-clair.txt` + alternative `--vault`).
- [ ] **Step 2: ROADMAP** — consigner l'extension comme clôturée, hors des « contraintes invariantes » du cœur.
- [ ] **Step 3: `scan.sh`/`scan.bat`** — si `nuclei`/`wpscan` absents du PATH, afficher un rappel d'installation (non bloquant).
- [ ] **Step 4: Supprimer `NUL` et `ck_err.txt`** (`git rm --cached` si suivis ; sinon suppression disque).
- [ ] **Step 5: `python -m clearkey --help`** s'affiche sans erreur ; `python -m pytest -q` vert.
- [ ] **Step 6: Commit**

```bash
git add README.md ROADMAP.md scan.sh scan.bat
git rm -f NUL ck_err.txt 2>/dev/null || true
git commit -m "docs: Nuclei/WPScan + secrets-en-clair.txt ; nettoyage fichiers parasites"
```
