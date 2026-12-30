#!/usr/bin/env bash
# Lanceur clearkey (Git-Bash / Linux / macOS).
#   ./scan.sh                         -> demande les URL (ou lit urls.txt)
#   ./scan.sh https://a https://b     -> scanne ces URL
# Les rapports (html + json + sarif) sont écrits dans resultats/<horodatage>/,
# puis le rapport HTML et le dossier sont ouverts automatiquement.
set -uo pipefail
cd "$(dirname "$0")"                       # se placer dans le dossier du projet

PY="python"; command -v python >/dev/null 2>&1 || PY="python3"

# --- Cibles : arguments, sinon on DEMANDE le fichier .txt des URL ------------
TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  read -rp "Chemin du fichier .txt contenant les URL (une par ligne) [urls.txt] : " file
  file="${file:-urls.txt}"
  file="${file%\"}"; file="${file#\"}"     # retirer les guillemets (glisser-déposer)
  file="${file/#\~/$HOME}"                 # ~ -> dossier perso
  [ -f "$file" ] || { echo "Fichier introuvable : $file"; exit 1; }
  TARGETS=("$file")
fi

# --- Confirmation de propriété (--check-live envoie TES clés aux fournisseurs) -
read -rp "Confirmes-tu auditer TES propres actifs ? (oui/non) " own
case "${own,,}" in oui|o|yes|y) ;; *) echo "Annulé."; exit 1 ;; esac

# --- Rappel (non bloquant) : outils externes facultatifs ---------------------
for t in nuclei wpscan trufflehog; do
  command -v "$t" >/dev/null 2>&1 || \
    echo "Note : '$t' introuvable dans le PATH — installez-le pour l'activer (facultatif)."
done

STAMP="$("$PY" -c "import datetime;print(datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))")"
OUT="resultats/$STAMP"

# --- Grande liste ? → mode page par page + async (rapide, poli, sans re-crawl) -
MODE=()
if [ ${#TARGETS[@]} -eq 1 ] && [ -f "${TARGETS[0]}" ]; then
  n="$(grep -cE '^[[:space:]]*[^#[:space:]]' "${TARGETS[0]}" 2>/dev/null || echo 0)"
  if [ "${n:-0}" -gt 1000 ]; then
    MODE=(--pages --async)
    echo "Grande liste détectée ($n URL) → mode page par page (async)."
  fi
fi

PYTHONPATH=. "$PY" -m clearkey "${TARGETS[@]}" "${MODE[@]}" \
  --check-live --i-own-these-assets --out-dir "$OUT"
rc=$?

# --- Ouvrir le rapport HTML + le dossier -------------------------------------
open_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cmd.exe //c start "" "$(cygpath -w "$1")" >/dev/null 2>&1 && return
  fi
  for o in xdg-open open; do
    command -v "$o" >/dev/null 2>&1 && "$o" "$1" >/dev/null 2>&1 && return
  done
}
if [ -f "$OUT/rapport.html" ]; then
  open_path "$OUT/rapport.html"
  open_path "$OUT"
fi
exit $rc
