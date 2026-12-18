#!/bin/bash
# Reruns after the methods review (18 Dec 2026). Memory-heavy steps run one at a time.
cd "$(dirname "$0")/../.."
L=datasets/v11/post_review.log
s() { echo "[review] $(date +%T) $*" >> $L; }
while pgrep -f "gate_g2.py datasets/v11" >/dev/null || pgrep -f more_replicates.sh >/dev/null; do sleep 30; done
s "replicates: $(ls datasets/v11_replicates/*/.done | wc -l)"
s null;  python3 scripts/v11/v100_gate.py release/data/ml results/v100_g2.csv 3 >> datasets/v11/v100_gate.log 2>&1 &
V1=$!
python3 scripts/v11/null_calibration.py datasets/v11 datasets/v11_replicates results/v11_null.csv >> $L 2>&1 || s "null FAILED"
wait $V1 || s "v100 gate FAILED"
s loss;  python3 scripts/v11/loss_check.py datasets/v11_replicates results/v11_loss.csv >> $L 2>&1
s final; python3 scripts/v11/gate_final.py datasets/v11/validation.csv results/v11_g2.csv results/v11_null.csv results >> $L 2>&1 || s "final FAILED"
s bench; python3 scripts/v11/benchmark.py datasets/v11_tables results/v11_bench >> $L 2>&1 || s "bench FAILED"
python3 scripts/v11/identity_probe.py datasets/v11_tables results/v11_bench >> $L 2>&1 || s "identity FAILED"
s analyze; python3 scripts/v11/analyze_preds.py results/v11_bench >> $L 2>&1 || s "analyze FAILED"
s split; python3 scripts/v11/split_effect.py datasets/v11_tables results/v11_split_effect.csv >> $L 2>&1 || s "split FAILED"
s audit; python3 scripts/v11/audit_versions.py release/data/ml datasets/v11_tables results/v11_audit.csv >> $L 2>&1 || s "audit FAILED"
s DONE
