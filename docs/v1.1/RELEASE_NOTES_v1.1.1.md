# Release notes: VeReMiVNDN v1.1.1

v1.1.1 changes no data of v1.1.0. The 375 runs, the consolidated tables and
the gate report are those of v1.1.0. It adds checks, controls and
documentation used by the article that describes v1.1.

## Added

- `scripts/v11/validate_dataset_e2e.py`: 45 row-level integrity checks over
  every run and the consolidated table (row counts, labels, attack windows,
  value ranges, constant columns, realized attack rates against the configured
  ones). All 45 pass on v1.1.0; the report is in the release assets
  (`validation/checks.csv`, `checks.md`).
- Inert negative controls for gate G2: configs `V11_InterestFloodingInert`
  and `V11_RoutingInfoFloodInert` (attack intensity 0, same attackers and
  labels, no attack packet sent) and `scripts/v11/inert_controls.sh`
  (60 runs: two attacks, low and medium density, ratios 5/10/20, traces 1-5).
  G2 rejects all 60 (`results/v11_inert_gate.csv`). The 60 runs are a release
  asset (`v11_inert_runs.tar.zst`).
- `scripts/v11/fold_rotation.py`: the trace split rotated over five folds and
  the held-out density over three, for the random forest, the Magsi-style
  forest and gradient boosting (`results/fold_rotation*.csv`).
- `scripts/v11/bench_recent.py`, `scripts/v11/proxy_fan_per_attack.py`: an
  indicator-set proxy built from the abstract of Fan et al. (TNSM 2025). It
  scores below its own entropy indicator, so it is documented, not used as a
  baseline.
- `results/v11_g2_weak_effect_runs.csv`: the 11 sparse Selective Forwarding
  runs that pass G2 only through the Data the gray hole dropped.

## Changed

- `docs/v1.1/DATA_DICTIONARY.md`: configured versus effective attack window in
  `nodes.csv`; per-row meaning of `attackType` and `attackIntensity`; the two
  features that are zero in every row (`nackRate`, `lowTrustPacketRatio`); a
  section on the weak-effect runs and `G2_pass_original` (349 of 360);
  `ratio` is in percent.
