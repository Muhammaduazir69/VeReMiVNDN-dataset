#!/bin/bash
# Stage the v1.1.0 release under release_v11/stage (hard links, no copies) and
# write CHECKSUMS.sha256. Publishing is a separate, manual step.
set -e
cd "$(dirname "$0")/../.."
S=release_v11/stage; rm -rf "$S"; mkdir -p "$S/runs" "$S/replicates" "$S/roletwins" "$S/tables" "$S/results"
for d in datasets/v11/*/; do t=$(basename "$d"); [ -f "$d/.done" ] || continue
  mkdir -p "$S/runs/$t"; for f in nodeview.csv.gz nodes.csv run.ini run.sca.gz; do ln "$d/$f" "$S/runs/$t/$f"; done; done
for d in datasets/v11_replicates/*/; do t=$(basename "$d"); [ -f "$d/.done" ] || continue
  mkdir -p "$S/replicates/$t"; for f in nodeview.csv.gz nodes.csv run.ini run.sca.gz; do ln "$d/$f" "$S/replicates/$t/$f"; done; done
for d in datasets/v11_roletwins/*/; do t=$(basename "$d"); [ -f "$d/.done" ] || continue
  mkdir -p "$S/roletwins/$t"; for f in nodeview.csv.gz nodes.csv run.ini run.sca.gz; do ln "$d/$f" "$S/roletwins/$t/$f"; done; done
for f in nodeview.parquet nodes.parquet runs.csv; do ln datasets/v11_tables/$f "$S/tables/$f"; done
for f in validation.csv validation_roletwin.csv nesting.csv cbr_benign.csv; do cp datasets/v11/$f "$S/"; done
cp results/v11_null.csv results/v11_loss.csv results/v11_geomloss.csv results/v11_load.csv results/v11_rif.csv \
   results/v11_audit.csv results/v11_audit_z.csv results/v11_g2.csv results/v11_null_cells.csv \
   results/v11_g2_robustness.csv results/v11_placebo_a.csv results/v11_placebo_b.csv results/v11_cp_spread.csv \
   results/v11_hash.csv results/v11_split_effect.csv results/v100_g2.csv results/v100_placebo.csv results/v100_twin.csv "$S/results/"
cp -r results/v11_bench "$S/results/"
cp release_v11/README_v1.1.md "$S/README.md"
cp release_v11/DATA_DICTIONARY.md release_v11/ERRATUM_v1.0.0.md release_v11/RELEASE_NOTES.md release_v11/splits.md "$S/"
(cd "$S" && find . -type f ! -name CHECKSUMS.sha256 -print0 | sort -z | xargs -0 sha256sum > CHECKSUMS.sha256)
echo "runs $(ls $S/runs | wc -l), replicates $(ls $S/replicates | wc -l), files $(wc -l < $S/CHECKSUMS.sha256), size $(du -shL $S | cut -f1)"
