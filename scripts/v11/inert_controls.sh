#!/usr/bin/env bash
# Negative controls for gate G2: inert IF and RIF attackers (intensity 0),
# low and medium density, ratios 5/10/20, traces 1-5, six runs in parallel.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
jobs=()
for a in InterestFloodingInert RoutingInfoFloodInert; do for d in med low; do for r in 5 10 20; do for s in 1 2 3 4 5; do
  jobs+=("$a $d $r $s"); done; done; done; done
i=0
for j in "${jobs[@]}"; do
  port=$((16000 + i))
  echo "$j $port"
  i=$((i+1))
done | xargs -P 6 -L 1 bash -c 'scripts/v11/run_v11.sh $0 $1 $2 $3 $4 300s '"$ROOT"'/datasets/v11_inert'
echo finished
