#!/usr/bin/env bash
#
# run_v11.sh - one VeReMiVNDN v1.1 run.
#
# Usage: scripts/v11/run_v11_rep.sh <low|med|high> <seed> <port> [simtime] [outroot] [offset]
#
# A second benign run of trace <seed> with OMNeT++ seed set <seed>+100: the
# same vehicles on the same routes, a different random stream. Matched AUCs
# between it and the benign run calibrate the null of Proposition 2.
#
# Output: <outroot>/<tag>/ with nodeview.csv.gz (one row per vehicle per
# second), nodes.csv (one row per vehicle), run.sca.gz (OMNeT++ scalars) and
# run.ini (the exact parameters). A run is accepted only when OMNeT++ reports
# that the time limit was reached and every vehicle wrote its manifest row.
#
set -uo pipefail
ATTACK=Benign; DENS=$1; PCT=0; SEED=$2; PORT=$3; SIMT=${4:-300s}; OFF=${6:-100}; SEEDSET=$((SEED + OFF))
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTROOT=${5:-$ROOT/datasets/v11_replicates}
if [ "$ATTACK" = Benign ]; then TAG="BenignRep_${DENS}_s${SEED}"; [ "$OFF" != 100 ] && TAG="${TAG}_o${OFF}"; CFG=V11_Benign
else TAG="${ATTACK}_${DENS}_r$(printf %02d "$PCT")_s${SEED}"; CFG=V11_$ATTACK; fi
OUT="$OUTROOT/$TAG"
[ -f "$OUT/.done" ] && { echo "[v11] skip $TAG"; exit 0; }
rm -rf "$OUT"; mkdir -p "$OUT"
W="$ROOT/simulations/configs/v11work/$PORT"
rm -rf "$W"; mkdir -p "$W"
RATIO=$(python3 -c "print($PCT/100)")
cd "$ROOT/simulations/configs"
START=$(date +%s)
PLANECSV_DIR="v11work/$PORT/plane" RESULT_DIR="v11work/$PORT/res" TRACI_PORT=$PORT \
  "$ROOT/scripts/miids/run_one.sh" "$CFG" "$SIMT" veremivndn_v11.ini 0 \
  --seed-set=$SEEDSET --"*.v11Seed=$SEED" --"*.v11AttackerRatio=$RATIO" \
  --"*.manager.launchConfig=xmldoc(\"../scenarios/sumo/v11_${DENS}_s${SEED}.launchd.xml\")" \
  --"*.vehicle[*].controller.nodeViewFile=\"v11work/$PORT/nodeview.csv\"" \
  --"*.vehicle[*].controller.nodeManifestFile=\"v11work/$PORT/nodes.csv\"" \
  > "$W/run.log" 2>&1
END=$(date +%s)
if ! grep -q "Simulation time limit reached" "$W/run.log"; then
  tail -30 "$W/run.log" > "$OUT/FAILED.log"; echo "[v11] FAILED $TAG"; exit 1
fi
SCA=$(ls "$W"/res/*.sca | head -1)
VEH=$(awk '/^scalar/ && $2 ~ /vehicle\[[0-9]+\]\.controller$/ && $3=="telemetryRows" {c++} END{print c+0}' "$SCA")
MAN=$(($(wc -l < "$W/nodes.csv") - 1))
if [ "$VEH" -lt 50 ] || [ "$VEH" -ne "$MAN" ]; then
  echo "vehicles in sca=$VEH manifest=$MAN" > "$OUT/FAILED.log"; echo "[v11] INCOMPLETE $TAG"; exit 1
fi
gzip -c "$W/nodeview.csv" > "$OUT/nodeview.csv.gz"
cp "$W/nodes.csv" "$OUT/nodes.csv"
gzip -c "$SCA" > "$OUT/run.sca.gz"
{ echo "tag=$TAG"; echo "config=$CFG"; echo "density=$DENS"; echo "attackerRatio=$RATIO";
  echo "seed=$SEED"; echo "simtime=$SIMT"; echo "wallSeconds=$((END-START))"; echo "vehicles=$VEH"; } > "$OUT/run.ini"
rm -rf "$W"
touch "$OUT/.done"
echo "[v11] done $TAG in $((END-START)) s, $VEH vehicles"
