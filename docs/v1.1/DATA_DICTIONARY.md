# VeReMiVNDN v1.1.0: data dictionary

One row per vehicle per whole simulated second, from t = 30 s until the vehicle
leaves or the run ends at 300 s. Every feature is computed by the vehicle
itself, in the simulator, from what it sent, received and holds in its tables.
Unless a column says otherwise, a feature summarizes the **window of the last
W = 10 completed seconds** `[t-10, t-1]`. No feature accumulates over the
vehicle's stay, so a row does not encode how long the vehicle has been in the
network (this was defect F2 of v1.0.0).

Rates are per second of observed time: a vehicle younger than 10 s is divided by
its age, not by 10. Ratios are 0 when their denominator is 0.

## Files per run (`<tag>/`)

| File | Content |
|---|---|
| `nodeview.csv.gz` | the rows described below |
| `nodes.csv` | one line per vehicle: identity, role, entry and exit time, attacker flag, configured attack window (`attackStart` = 60, `attackStop` = 240 for every attacker; -1 for honest vehicles), own requests issued and satisfied. The effective window of an attacker is [max(60, entry), min(240, exit)); an attacker that leaves before 60 s or enters at or after 240 s never attacks |
| `run.sca.gz` | OMNeT++ scalars of the run (attack counters, channel losses, invariant counter) |
| `run.ini` | run tag, configuration, density, attacker ratio, trace seed, wall time, vehicle count |

Run tags: `Benign_<density>_s<trace>` and `<Attack>_<density>_r<05|10|20>_s<trace>`.
Densities `low`, `med`, `high` hold 80, 150 and 300 vehicles at steady state.
Traces 1 to 5 are different SUMO route files; the benign run and every attack run
of one (density, trace) replay the same trace with the same random seed.

## Metadata and labels (not features)

| Column | Meaning |
|---|---|
| `timestamp` | simulated second t of the row |
| `nodeId` | OMNeT++ vehicle index; equal to the SUMO identifier `v<nodeId>` |
| `role` | `consumer`, `forwarder` or `producer`, from a hash of the index and trace |
| `entryTime`, `timeSinceEntry` | when the vehicle entered, and t minus that; identity information, kept for audits only |
| `positionX`, `positionY` | position in m; describes a place, excluded from the benchmark |
| `isAttackerNode` | 1 if the vehicle carries the attack module in this run (whole run) |
| `isAttack` | 1 if the vehicle is an attacker **and** t lies in its attack window [60, 240) s; this is the label of the benchmark |
| `attackType`, `attackIntensity` | per row: the attack and its intensity while the vehicle is attacking (`isAttack` = 1); `Benign` and 0 in every other row, including an attacker's rows outside its window. In `nodes.csv` the attack type of an honest vehicle is empty (null) |
| `attackersInRange`, `attackTypesInRange` | number and types of attackers within radio range of this vehicle at t (ground truth for neighbor-side tasks) |

Attackers are chosen by `hash(index, trace, 101) < ratio`, so the 5 % set is
inside the 10 % set, which is inside the 20 % set, and the choice does not
depend on entry order (defect F1 of v1.0.0).

## Features (78 behavioral columns; 80 with position)

### Network (10)
| Column | Meaning |
|---|---|
| `interestRate`, `dataRate` | Interests and Data received per second |
| `avgInterestSize`, `avgDataSize` | mean size in bytes of received Interests and Data |
| `packetDropRate` | packets the forwarder discarded over NDN packets received |
| `avgHopCount` | mean hop count carried by received Interests |
| `interestDataRatio` | Interests received over Data received |
| `nackRate` | NACKs received per second. **Zero in every row of v1.1**: the forwarder returns a NACK only to its local application, never over the air |
| `avgRTT`, `jitter` | mean and standard deviation, in s, of the round-trip time of the vehicle's own satisfied requests |

### NDN tables (15)
| Column | Meaning |
|---|---|
| `pitOccupancy`, `pitSize` | PIT entries at t, as a share of capacity and as a count (never above capacity; defect F5 of v1.0.0) |
| `avgPitLifetime` | mean time in s that PIT entries removed in the window had been pending |
| `pitSatisfactionRate` | PIT entries satisfied over entries removed in the window |
| `fibSize`, `avgFibEntryHopCount` | static plus learned FIB entries; mean cost of the learned routes |
| `csOccupancy`, `csSize` | Content Store fill as a share and as a count |
| `cacheHitRatio`, `cacheMissRatio` | CS hits and misses over lookups in the window |
| `avgCacheEntryAge` | mean age in s of the cached Data at t |
| `contentStoreDiversity` | distinct Data names received in the window |
| `pendingInterestDiversity` | distinct two-component name prefixes among received Interests |
| `faceUtilization` | channel load heard by the vehicle: airtime of all frames heard in the last 100 ms divided by 100 ms. Overlapping frames are counted twice, so this is an offered load, not the channel busy ratio; it can exceed 1 and is capped at 1.5 |
| `avgForwardingDelay` | mean delay in s between receiving and relaying an Interest |

### Trust and security (8)
| Column | Meaning |
|---|---|
| `avgTrustScore`, `minTrustScore`, `maxTrustScore`, `trustVariance` | per sender, the share of its Data that verified; then mean, minimum, maximum and variance over senders |
| `signatureVerificationRate`, `signatureFailureRate` | received Data that verified, and its complement |
| `unsignedDataRatio` | received Data that carried no signature |
| `lowTrustPacketRatio` | received Data whose trust score was below 0.5. **Zero in every row of v1.1**: none of the eight attacks marks Data with a low trust score. Kept for column compatibility with v1.0.0 |

### Temporal (10)
| Column | Meaning |
|---|---|
| `interestRateVariance` | variance of the per-second Interest count over the window |
| `burstiness` | coefficient of variation of Interest inter-arrival times |
| `periodicity` | lag-1 autocorrelation of the per-second Interest count |
| `trendSlope` | least-squares slope of the per-second Interest count |
| `interArrivalTimeMean`, `interArrivalTimeStdDev` | of received Interests, in s |
| `windowInterestCount`, `windowDataCount` | Interests and Data received in the window |
| `shortTermInterestRate` | Interests received in second t-1 |
| `longTermInterestRate` | Interests received per second over the last 30 completed seconds |

### Naming and privacy (5)
| Column | Meaning |
|---|---|
| `nameEntropy` | Shannon entropy in bits of received Interest names |
| `uniqueNamesRatio` | distinct names over Interests received |
| `repeatedNonceRatio` | Interests that repeated an already seen (name, nonce) pair |
| `locationExposureRisk`, `anonymityScore` | share of received Interests whose name carries a vehicle or RSU identifier, and its complement |

### Mobility (6, of which 2 are positions)
`speed` (m/s), `acceleration` (m/s²), `direction` (heading, rad), `positionX`,
`positionY`, `neighborCount` (distinct senders heard in the last 2 s).

### Statistical (5)
`totalPackets`, `totalBytes` (received in the window), `avgPacketSize`,
`packetSizeVariance`, `trafficEntropy` (entropy of the Interest, Data, NACK and
announcement mix).

### Control plane (10, new in v1.1)
| Column | Meaning |
|---|---|
| `annRxRate`, `annTxRate` | prefix announcements received and sent per second |
| `annDistinctPrefixes`, `annDistinctOrigins` | distinct prefixes and distinct origins among received announcements |
| `annMinCost` | lowest learned cost (announced cost + 1) heard in the window; -1 if none |
| `annMeanLifetime` | mean lifetime in s of received announcements |
| `fibLearnedSize` | learned routes in the FIB at t |
| `fibChurnRate` | learned routes added, expired or evicted per second |
| `fibBestChangeRate` | changes of the best next hop per second |
| `fibEvictionRate` | learned routes evicted per second because the table was full |

### Forwarding behavior (11, new in v1.1)
| Column | Meaning |
|---|---|
| `designatedRxRate` | Interests per second that named this vehicle as next hop |
| `relayTxRate`, `relaySuppressRate` | Interests relayed, and backup relays cancelled after overhearing, per second |
| `designatedUnansweredRatio` | Interests this vehicle handed to a designated next hop that were not relayed by that hop within 0.5 s (watchdog) |
| `broadcastFallbackRatio` | Interests sent by broadcast because no route was known |
| `ownRequestRate` | the vehicle's own requests per second |
| `ownSatisfactionRatio`, `ownInvalidDataRatio` | own requests answered with valid Data, and with invalid Data, over own requests resolved |
| `pitAggregationRate` | Interests aggregated into an existing PIT entry per second |
| `txDataRate` | Data sent per second (own content, cache hits and replies) |
| `staleDataRatio` | received Data older than its freshness period |

## Consolidated tables (`tables/`)

`nodeview.parquet` concatenates every run with the columns `run`, `scenario`,
`density`, `ratio` and `seed` added; `nodes.parquet` does the same for the
manifests; `runs.csv` lists one line per run with rows, attacker rows, wall time
and vehicle count. `validation.csv` holds the gate results of every run.

### Weak-effect runs

Gate G2 with the harm route as fixed before the campaign is `G2_pass_original` in
`validation.csv`:
both contrasts clear max(0.70, replicate null), or honest consumers accepted at
least 50 forged, stale or replayed Data (`harmPassOriginal`). 349 of the 360
attack runs pass it. The other 11 are sparse Selective Forwarding runs (low
density, or 5% attackers at medium density) whose only evidence is the Data the
attacker dropped (`G3_grayHoleDropped`, counted at the attacker). They pass the
extended rule `G2_pass_contrast` but should be left out, or reported separately,
by users who need every attack run to show a measured effect on honest vehicles.
`ratio` in `runs.csv` and in the tables is in percent (0, 5, 10, 20).
