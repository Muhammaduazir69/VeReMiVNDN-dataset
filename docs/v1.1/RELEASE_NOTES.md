# Release notes: VeReMiVNDN v1.1.0

v1.1.0 replaces v1.0.0. It changes the simulator, the attacker selection, the
features and the validation, so models trained on v1.0.0 cannot be compared
with models trained on v1.1.0. Use v1.0.0 only to reproduce the erratum.

## Fixes of the defects found in v1.0.0

| ID | Defect in v1.0.0 | Fix in v1.1.0 | Check |
|----|------------------|---------------|-------|
| F1 | Attackers were the first vehicles to enter (`vehicle[0..n-1]`), so vehicle index and entry time identified them | Attackers are chosen by a keyed hash of vehicle index and trace; the sets are nested across ratios | Gate G1 and G5 (identity probe), `nesting.csv` |
| F2 | Most features were cumulative since vehicle start, so they encoded vehicle age | All features cover the last 10 completed seconds; one long-term rate covers 30 s | Audit check A3 |
| F3 | The hijacker's advertisement was a plain message that receivers dropped | Signed `PrefixAnnouncement` packets; forwarders learn routes and pick a designated next hop | Gate G2 (contrast: the hijacker and its neighbors change more than unexposed vehicles, beyond a replicate null) |
| F4 | The routing flood only incremented counters | The flood sends announcements that occupy FIB entries and airtime | Gate G2 and G3 |
| F5 | Attack runs carried no Data, and `pitSize` wrapped to 4.29e9 | Producers answer in every run; PIT counters are checked by invariants | Gate G4 |

## New in v1.1.0

- Four further attacks: Content Poisoning, Selective Forwarding, Replay and
  Cache Pollution, for eight in total.
- Load-aware reception: loss depends on distance and on the channel load
  (offered airtime) each receiver hears.
- A benign twin for every attack run (same trace and random seed); a role
  twin (same roles, no attack) for each of the 90 Content Poisoning and
  Selective Forwarding runs, whose attackers are forced into a role; and 45
  benign replicates (seed sets +100, +200, +300) that calibrate the null.
- Release gates G1 to G5 per run in `validation.csv`. G2 is a contrast:
  attackers (G2a) and their exposed honest neighbors (G2b) must change more
  than honest vehicles with no attacker in range, above max(0.70, replicate
  null of the density-ratio cell); or the run did at least 50 packets of
  direct harm (forged, stale or replayed Data accepted by honest consumers,
  or Data a gray hole dropped). Every released run passes G1, G2 and G4. The
  dropped-Data route was added after 11 sparse gray-hole runs failed the
  contrasts; `G2_pass_original` keeps the first definition (349 of 360).
- A within-run placebo test for both versions (`results/*placebo*.csv`):
  v1.0.0 neighbor contrasts are at chance, v1.1 far above it.
- Benchmark scripts with trace, density, leave-one-attack-out and random
  splits, and eleven detectors.

## Compatibility

- Column names follow v1.0.0 where the meaning is unchanged. Renamed and new
  columns are listed in `DATA_DICTIONARY.md`.
- Labels: `isAttack` marks rows of attacker vehicles while the attack is
  active (60 s to 240 s); `attackersInRange` gives exposure of honest vehicles.

## Acknowledgment

The defects F1 to F5 were reported by an independent evaluation of v1.0.0
shared with the authors before its submission. See `ERRATUM_v1.0.0.md`.
