#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# =============================================================
#  SALOMON REV — Pipeline malware automatisée
#  Salomon REV — en hommage à la NSA et à l'équipe Ghidra
#  Usage : ./salomon_batch.sh <dossier_echantillons> <dossier_sortie>
#  1 commande = YARA+IOC + analyse Ghidra/PyGhidra + rapport HTML
# =============================================================
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SAMPLES="${1:?usage: salomon_batch.sh <samples_dir> <out_dir>}"
OUT="${2:?usage: salomon_batch.sh <samples_dir> <out_dir>}"
export LANG="${LANG:-C.UTF-8}" LC_ALL="${LC_ALL:-C.UTF-8}"

DIST="${SALOMONREV_HOME:-}"
if [ -z "$DIST" ]; then
  for c in "$HERE/ghidra_12.2_Hommage NSA" \
           "$HERE/../salomonrev-dist/ghidra_12.2_Hommage NSA" \
           "$HERE/../dist/ghidra_12.2_Hommage NSA"; do
    [ -d "$c" ] && DIST="$c" && break
  done
fi
RULES="${SALOMON_RULES:-$HERE/rules/salomonrev-rules.yar}"
export SALOMON_RULES="$RULES"
export SALOMONREV_HOME="${DIST:-}"
mkdir -p "$OUT" "$OUT/reports"
export SALOMON_REPORT_DIR="$OUT/reports"

echo "== SALOMON REV · pipeline malware =="
echo "   échantillons : $SAMPLES"
echo "   sortie       : $OUT"
echo "   règles       : $RULES"

# détection PyGhidra
HAVE_PY=0
python3 -c "import pyghidra" 2>/dev/null && HAVE_PY=1
[ -n "$DIST" ] && [ "$HAVE_PY" = 1 ] && echo "   profondeur   : Ghidra (PyGhidra)" || echo "   profondeur   : YARA/IOC seul"

N=0
for f in "$SAMPLES"/*; do
  [ -f "$f" ] || continue
  N=$((N+1))
  base=$(basename "$f" | tr ' /' '__')
  echo "---- [$N] $base ----"

  # 1) YARA + IOC (standalone, toujours)
  python3 "$HERE/salomon_yara.py" -r "$RULES" --json "$OUT/$base.yara.json" -q "$f" \
    && echo "     YARA/IOC OK" || echo "     YARA/IOC EN ÉCHEC"

  # 2) analyse profonde Ghidra via PyGhidra (si dispo)
  if [ -n "$DIST" ] && [ "$HAVE_PY" = 1 ]; then
    GHIDRA_INSTALL_DIR="$DIST" python3 "$HERE/salomon_pyghidra_run.py" "$f" \
      > "$OUT/$base.ghidra.log" 2>&1 \
      && echo "     Ghidra OK" || echo "     Ghidra: voir $base.ghidra.log"
  fi
done

# 3) rapport consolidé (ne pas passer de motif littéral si vide)
shopt -s nullglob
inputs=("$OUT"/*.yara.json "$OUT/reports"/*.json)
if [ ${#inputs[@]} -gt 0 ]; then
  python3 "$HERE/salomon_report.py" "${inputs[@]}" \
    --out "$OUT/SALOMONREV-rapport-consolide.html" \
    --title "SALOMON REV — Rapport de triage ($N échantillons)"
else
  echo "Aucun résultat JSON à consolider." >&2
fi
echo "== terminé : $OUT/SALOMONREV-rapport-consolide.html =="
