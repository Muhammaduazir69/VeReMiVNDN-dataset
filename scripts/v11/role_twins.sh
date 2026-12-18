#!/bin/bash
# Role twins for the two attacks that force roles (see veremivndn_v11.ini).
# 2 attacks x 3 densities x 3 ratios x 5 traces = 90 runs, 6 at a time.
cd "$(dirname "$0")/../.."
OUT=datasets/v11_roletwins; mkdir -p $OUT; L=$OUT/campaign.log
i=0
for d in high med low; do for a in ContentPoisoningRoleTwin SelectiveForwardingRoleTwin; do
  for r in 5 10 20; do for s in 1 2 3 4 5; do
    while [ "$(jobs -rp | wc -l)" -ge 6 ]; do sleep 5; done
    scripts/v11/run_v11.sh $a $d $r $s $((18000 + i)) 300s "$PWD/$OUT" >> $L 2>&1 &
    i=$((i + 1))
  done; done
done; done
wait
echo "DONE $(ls $OUT/*/.done | wc -l)" >> $L
