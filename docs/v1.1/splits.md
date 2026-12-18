# Splits used in the paper

A sample is one row of `tables/nodeview.parquet` (one vehicle, one second) with
`timestamp >= 40`, so every 10 s window lies inside the logged period. The
label is `isAttack`. Features are the 80 telemetry columns minus `positionX`
and `positionY` (78 columns, listed in `results/v11_bench/features.json`).
Seeds 1 to 5 are five different SUMO traces, each with its own attacker sets.

| Split  | Train                                   | Threshold selection           | Test                                       |
|--------|-----------------------------------------|-------------------------------|--------------------------------------------|
| trace  | seeds 1-2, all runs                     | seed 3                        | seeds 4-5                                  |
| density| low and medium density, seeds 1-2       | low and medium, seed 3        | high density, seeds 4-5                    |
| loao   | the seven other attacks + benign, seeds 1-2 | the seven other attacks + benign, seed 3 | the held-out attack + benign, seeds 4-5 |
| random | 60 % of rows                            | 10 % of rows                  | 30 % of rows                               |

The first three splits keep each run, and therefore each vehicle, on one side.
The random split does not: it places other seconds of each test vehicle in the
training data. Consecutive rows of one vehicle share 9 of their 10 window
seconds, so the random split overstates every detector. It is included only to
measure that effect; do not report results on it alone.

Confidence intervals in the paper are 95 % percentile bootstrap intervals over
test runs (1000 resamples of whole runs).

`scripts/v11/benchmark.py` implements all four splits; the function `split()`
is the reference definition.
