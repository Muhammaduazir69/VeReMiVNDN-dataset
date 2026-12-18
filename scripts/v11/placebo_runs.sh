#!/bin/bash
cd "$(dirname "$0")/../.."
python3 scripts/v11/placebo.py v100 release/data/ml results/v100_placebo.csv 3 > datasets/v11/placebo.log 2>&1
python3 scripts/v11/placebo.py v11 datasets/v11 results/v11_placebo_a.csv 3 - "" ContentPoisoning,SelectiveForwarding >> datasets/v11/placebo.log 2>&1
echo PLACEBO_DONE >> datasets/v11/placebo.log
