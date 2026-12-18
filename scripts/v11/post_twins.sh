#!/bin/bash
# After the role twins: re-gate Content Poisoning and Selective Forwarding
# against them, then rebuild the gate decision.
cd "$(dirname "$0")/../.."
L=datasets/v11/post_twins.log
while ! grep -q "^DONE" datasets/v11_roletwins/campaign.log 2>/dev/null; do sleep 30; done
while pgrep -f "scripts/v11/benchmark.py" >/dev/null; do sleep 30; done   # keep memory free for the benchmark
echo "twins: $(ls datasets/v11_roletwins/*/.done | wc -l)" >> $L
A=ContentPoisoning,SelectiveForwarding
python3 scripts/v11/gate_g2.py datasets/v11 results/v11_g2_rt.csv 3 datasets/v11_roletwins $A >> $L 2>&1
python3 scripts/v11/validate_release.py datasets/v11 datasets/v11_roletwins $A >> $L 2>&1
python3 scripts/v11/placebo.py v11 datasets/v11 results/v11_placebo_b.csv 3 datasets/v11_roletwins $A >> $L 2>&1
python3 - >> $L 2>&1 <<'PY'
import pandas as pd
g = pd.read_csv('results/v11_g2.csv'); r = pd.read_csv('results/v11_g2_rt.csv')
if 'twin' not in g: g['twin'] = 'benign'
g = pd.concat([g[~g.run.isin(r.run)], r], ignore_index=True).sort_values('run')
g.to_csv('results/v11_g2.csv', index=False); print('g2 rows', len(g), (g.twin == 'role').sum())
PY
python3 scripts/v11/gate_final.py datasets/v11/validation.csv results/v11_g2.csv results/v11_null.csv results >> $L 2>&1
echo POST_TWINS_DONE >> $L
