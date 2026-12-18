# VeReMiVNDN v1.1.0

A labeled misbehavior dataset and simulator for vehicular named data networking
(VNDN), rebuilt after an independent evaluation of v1.0.0. Read
[ERRATUM_v1.0.0.md](ERRATUM_v1.0.0.md) first if you have used v1.0.0.

## What changed from v1.0.0

- **Attackers no longer equal entry order.** They are chosen by a hash of the
  vehicle index and the trace. The 5 % set is inside the 10 % set, which is
  inside the 20 % set.
- **No cumulative features.** Every feature covers the last 10 completed
  seconds (one long-term rate covers 30 s).
- **A real control plane.** RSUs and producers send signed prefix
  announcements, and forwarders learn routes and pick a designated next hop.
  Name Prefix Hijacking and Routing Information Flood act through this plane.
- **Data in every run**, and PIT counters checked by invariants.
- **Load-aware reception**: loss grows with distance and with the channel load
  (offered airtime) each receiver hears.
- **Eight attacks** over four planes: Interest Flooding, Interest Aggregation,
  Name Prefix Hijacking, Routing Information Flood, Content Poisoning,
  Selective Forwarding, Replay and Cache Pollution.
- **Matched benign twins and a contrast gate.** Every attack run replays the
  trace and random seed of a benign run (for Content Poisoning and Selective
  Forwarding, of a role twin with the same roles), so every vehicle can be
  compared with itself. Gate G2 requires attackers and their neighbors to
  change more than vehicles out of reach, above a null from 45 benign
  replicates. Every released run passes the gates in `validation.csv`.
- **Content Poisoning caveat.** Poisoners are always producers, so role alone
  ranks poisoning rows at AUC 0.83; report poisoning results within producers.

## Layout

```
runs/<tag>/                  one directory per run (see DATA_DICTIONARY.md)
replicates/<tag>/            45 benign replicates (null calibration)
roletwins/<tag>/             90 role twins of the CP and SF runs
replicates/BenignRep_*/      second benign run per trace (null calibration only)
tables/nodeview.parquet      all runs, one row per vehicle-second
tables/nodes.parquet         all manifests
tables/runs.csv              one line per run
validation.csv               gate results per run (G1-G5)
splits.md                    trace, density, leave-one-attack-out and random splits
results/                     every number of the paper: null, loss, load, audit, benchmark
CHECKSUMS.sha256
```

The grid: 8 attacks x 3 densities (low, med, high) x 3 attacker ratios (5, 10,
20 %) x 5 traces = 360 attack runs, plus 15 benign runs. Each run lasts 300 s,
with attacks active from 60 s to 240 s.

## Load

```python
import pandas as pd
V = pd.read_parquet("tables/nodeview.parquet")
X = V.drop(columns=["run", "scenario", "density", "ratio", "seed", "timestamp", "nodeId",
                    "role", "entryTime", "timeSinceEntry", "positionX", "positionY",
                    "isAttackerNode", "isAttack", "attackType", "attackIntensity",
                    "attackersInRange", "attackTypesInRange"])
y = V.isAttack
```

Recommended split: train on traces 1 and 2, select thresholds on trace 3, test
on traces 4 and 5. Do not split rows at random. Consecutive rows of one vehicle
share 9 of their 10 window seconds, so a random split leaks.

## Reproduce

```bash
make MODE=release                               # OMNeT++ 6.0.3, Veins, SUMO 1.18
scripts/v11/run_v11.sh NamePrefixHijacking med 10 3 15001     # one run
scripts/v11/campaign_v11.sh 10                  # the whole grid
python3 scripts/v11/validate_release.py datasets/v11
python3 scripts/v11/build_tables.py datasets/v11 datasets/v11_tables
python3 scripts/v11/benchmark.py datasets/v11_tables results/v11_bench
```

The checks reported in the paper:

```bash
for o in 100 200 300; do for s in 1 2 3 4 5; do for d in low med high; do   # benign replicates (seed set s+o)
  scripts/v11/run_v11_rep.sh $d $s 16000 300s datasets/v11_replicates $o; done; done; done
scripts/v11/role_twins.sh                                         # 90 role twins
python3 scripts/v11/gate_g2.py datasets/v11 results/v11_g2.csv 4                     # contrasts G2a, G2b, G1p
python3 scripts/v11/gate_g2.py datasets/v11 results/v11_g2_rt.csv 3 datasets/v11_roletwins ContentPoisoning,SelectiveForwarding
python3 scripts/v11/validate_release.py datasets/v11 datasets/v11_roletwins ContentPoisoning,SelectiveForwarding
python3 scripts/v11/null_calibration.py datasets/v11 datasets/v11_replicates results/v11_null.csv   # replicate null
python3 scripts/v11/placebo.py v11 datasets/v11 results/v11_placebo_a.csv 3 - "" ContentPoisoning,SelectiveForwarding
python3 scripts/v11/placebo.py v11 datasets/v11 results/v11_placebo_b.csv 3 datasets/v11_roletwins ContentPoisoning,SelectiveForwarding
python3 scripts/v11/v100_gate.py release/data/ml results/v100_g2.csv 3                # same contrast on v1.0.0
python3 scripts/v11/placebo.py v100 release/data/ml results/v100_placebo.csv 3
python3 scripts/v11/v100_twin.py release/data/ml results/v100_twin.csv
python3 scripts/v11/gate_final.py datasets/v11/validation.csv results/v11_g2.csv results/v11_null.csv results
python3 scripts/v11/cp_spread.py datasets/v11 results/v11_cp_spread.csv
python3 scripts/v11/hash_check.py results/v11_hash.csv
python3 scripts/v11/split_effect.py datasets/v11_tables results/v11_split_effect.csv
python3 scripts/v11/identity_probe.py datasets/v11_tables results/v11_bench
python3 scripts/v11/analyze_preds.py results/v11_bench
python3 scripts/v11/loss_check.py datasets/v11_replicates results/v11_loss.csv                    # Lemma 2, measured loss
python3 scripts/v11/geom_loss.py datasets/v11 results/v11_geomloss.csv   # Lemma 2, recorded geometry
python3 scripts/v11/load_dist.py datasets/v11 results/v11_load.csv       # channel load per density
python3 scripts/v11/rif_mechanism.py datasets/v11 results/v11_rif.csv    # routing flood on neighbors
python3 scripts/v11/audit_versions.py release/data/ml datasets/v11_tables results/v11_audit.csv
```

## License

Data CC BY 4.0, code MIT, as in v1.0.0.
