#!/bin/bash
# Two further benign replicates per (density, trace), seed sets +200 and +300,
# for the per-cell null of gate G2.
cd "$(dirname "$0")/../.."
i=0
for off in 200 300; do for d in high med low; do for s in 1 2 3 4 5; do
  scripts/v11/run_v11_rep.sh $d $s $((17000 + i)) 300s "$PWD/datasets/v11_replicates" $off >> datasets/v11/replicates2.log 2>&1 &
  i=$((i + 1))
  while [ "$(jobs -rp | wc -l)" -ge 10 ]; do sleep 5; done
done; done; done
wait
echo "DONE $(ls datasets/v11_replicates/*_o*/.done 2>/dev/null | wc -l)" >> datasets/v11/replicates2.log
