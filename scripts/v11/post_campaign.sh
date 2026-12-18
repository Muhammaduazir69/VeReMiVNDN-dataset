#!/usr/bin/env bash
# post_campaign.sh - everything after the main grid, in order.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$ROOT"
export PATH=/home/uzair/Desktop/omnet++/omnetpp-6.0.3/bin:$PATH
LOG=datasets/v11/post.log; mkdir -p results
step() { echo "[post] $(date +%T) $*" | tee -a "$LOG"; }
while kill -0 "${1:-0}" 2>/dev/null; do sleep 30; done
step "campaign finished: $(ls datasets/v11/*/.done | wc -l) runs"
# 1. Interest Flooding runs that started before the nonce fix (02:56:02)
mkdir -p datasets/v11_stale
for d in InterestFlooding_high_r05_s1 InterestFlooding_high_r05_s2 InterestFlooding_high_r10_s1 \
         InterestFlooding_high_r10_s2 InterestFlooding_high_r20_s1; do
  [ -d datasets/v11/$d ] && mv datasets/v11/$d datasets/v11_stale/
done
# 2. rebuild with the Lemma 2 counters (no change to any random draw)
step "rebuild"; make MODE=release -j8 >> "$LOG" 2>&1 || { step "build failed"; exit 1; }
# 3. fill the grid again (reruns the stale runs and any failure)
step "refill grid"; scripts/v11/campaign_v11.sh 10 "$ROOT/datasets/v11" >> "$LOG" 2>&1
# 4. benign replicates (other seed set) for the null and for Lemma 2
step "replicates"; i=0
for d in high med low; do for s in 1 2 3 4 5; do
  i=$((i+1)); while [ "$(jobs -rp | wc -l)" -ge 10 ]; do sleep 2; done
  scripts/v11/run_v11_rep.sh $d $s $((16000+i)) 300s "$ROOT/datasets/v11_replicates" >> datasets/v11/replicates.log 2>&1 &
done; done; wait
step "replicates done: $(ls datasets/v11_replicates/*/.done | wc -l)"
# 5. analysis
step "validate";  python3 scripts/v11/validate_release.py datasets/v11 >> "$LOG" 2>&1
step "null";      python3 scripts/v11/null_calibration.py datasets/v11 datasets/v11_replicates results/v11_null.csv >> "$LOG" 2>&1
step "loss";      python3 scripts/v11/loss_check.py datasets/v11_replicates results/v11_loss.csv >> "$LOG" 2>&1
step "tables";    python3 scripts/v11/build_tables.py datasets/v11 datasets/v11_tables >> "$LOG" 2>&1
step "audit";     python3 scripts/v11/audit_versions.py release/data/ml datasets/v11_tables results/v11_audit.csv >> "$LOG" 2>&1
step "benchmark"; python3 scripts/v11/benchmark.py datasets/v11_tables results/v11_bench >> "$LOG" 2>&1
step "numbers";   (cd Paper_v11 && python3 code/make_numbers.py && python3 figures/make_fig_results.py) >> "$LOG" 2>&1
step "done"
