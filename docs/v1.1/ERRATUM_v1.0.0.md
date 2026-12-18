# Erratum for VeReMiVNDN v1.0.0

**Status:** v1.0.0 remains available for reproducibility of the IEEE Access
article (doi:10.1109/ACCESS.2026.3681896). It should not be used to train or
compare misbehavior detectors. Use v1.1.0.

An independent group of researchers evaluated v1.0.0 and,
before their own submission, shared five defects with us. We
confirmed each in the code and the released files. All five are fixed in
v1.1.0, in the simulator, with a new campaign.

| # | Defect in v1.0.0 | Consequence | Fix in v1.1.0 |
|---|---|---|---|
| F1 | Attackers were `vehicle[0..n-1]`, the first vehicles to enter | a detector given only the vehicle index and the time reaches an AUC of 0.96 on held-out seeds | attackers chosen by a hash of index and trace, nested across ratios, independent of entry order |
| F2 | Several features accumulated over the vehicle's stay | features encode time in the network | every feature is a 10-s window (30 s for one long-term rate) |
| F3 | The hijacking advertisement was a plain `cMessage` that receivers dropped | Name Prefix Hijacking never reached a neighbor | signed prefix announcements in a real control plane; a forged lower cost wins the next-hop choice |
| F4 | The routing-information flood only incremented a counter | no packet reached a neighbor | the flood sends announcements with fabricated prefixes that fill neighbors' learned FIB |
| F5 | Attack runs carried no Data, and `pitSize` wrapped to 4.29e9 | 0 % of attack-run rows received Data; 1,067,058 rows with a wrapped counter | producers and RSUs answer in every run; PIT counters checked by invariants (0 violations) |

Every v1.1.0 run also passes release gates that compare each attacker with
itself in the benign run of the same trace and seed. The gates, the audit of both
versions and the benchmark are described in the accompanying article.
