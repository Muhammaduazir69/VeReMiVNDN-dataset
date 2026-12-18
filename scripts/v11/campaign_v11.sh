#!/usr/bin/env bash
#
# campaign_v11.sh - the VeReMiVNDN v1.1 grid.
#
#   15 benign runs      3 densities x 5 seeds
#  360 attack runs      8 attacks x 3 densities x 3 attacker ratios x 5 seeds
#
# Every run of one (density, seed) replays one SUMO trace. Runs already
# marked .done are skipped, so the script can be restarted. The heaviest runs
# (high density) are queued first so that the tail of the campaign is short.
#
# Usage: scripts/v11/campaign_v11.sh [parallel] [outroot]
#
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PAR=${1:-10}; OUT=${2:-$ROOT/datasets/v11}
mkdir -p "$OUT"
ATTACKS="InterestFlooding InterestAggregation NamePrefixHijacking RoutingInfoFlood ContentPoisoning SelectiveForwarding ReplayAttack CachePollution"
JOBS=$(mktemp)
for d in high med low; do
  for s in 1 2 3 4 5; do
    echo "Benign $d 0 $s" >> "$JOBS"
    for a in $ATTACKS; do for r in 5 10 20; do echo "$a $d $r $s" >> "$JOBS"; done; done
  done
done
echo "[campaign] $(wc -l < "$JOBS") runs, $PAR in parallel, output $OUT"
i=0
while read -r a d r s; do
  i=$((i+1))
  while [ "$(jobs -rp | wc -l)" -ge "$PAR" ]; do sleep 2; done
  FREE=$(df --output=avail -k "$OUT" | tail -1)
  if [ "$FREE" -lt 1500000 ]; then echo "[campaign] less than 1.5 GB free, stopping"; break; fi
  "$ROOT/scripts/v11/run_v11.sh" "$a" "$d" "$r" "$s" $((15000 + i)) 300s "$OUT" >> "$OUT/campaign.log" 2>&1 &
done < "$JOBS"
wait
rm -f "$JOBS"
echo "[campaign] finished: $(ls "$OUT"/*/.done 2>/dev/null | wc -l) runs complete" | tee -a "$OUT/campaign.log"
