#!/bin/bash
# Remaining post-campaign steps (audit, benchmark, numbers, figures), run after
# post_campaign.sh was stopped at the audit for memory.
cd "$(dirname "$0")/../.."
L=datasets/v11/post.log
echo "[rest] $(date +%T) audit" >> $L
python3 scripts/v11/audit_versions.py release/data/ml datasets/v11_tables results/v11_audit.csv >> $L 2>&1 || { echo "[rest] audit FAILED" >> $L; exit 1; }
echo "[rest] $(date +%T) bench" >> $L
python3 scripts/v11/benchmark.py datasets/v11_tables results/v11_bench >> $L 2>&1 || { echo "[rest] bench FAILED" >> $L; exit 1; }
echo "[rest] $(date +%T) numbers" >> $L
(cd Paper_v11 && python3 code/make_numbers.py && python3 figures/make_fig_results.py) >> $L 2>&1 || { echo "[rest] numbers FAILED" >> $L; exit 1; }
echo "[rest] $(date +%T) DONE" >> $L
