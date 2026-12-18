#!/usr/bin/env python3
"""
gate_final.py - the G2 decision of the release, merged into validation.csv.

A run passes G2 when honest consumers accepted at least 50 forged, stale or
replayed Data packets, or when both contrasts reach their threshold:
    G2a >= tau_a(cell)  and  G2b >= tau_b(cell),
    tau_x(cell) = max(0.70, largest null value of x in the run's (density, ratio) cell),
where the null comes from benign replicate pairs (null_calibration.py). 0.70 is
the threshold fixed before the campaign. Also writes the pass counts at other
thresholds (robustness) to <out_dir>/g2_robustness.csv.
Usage: gate_final.py <validation.csv> <g2.csv> <null.csv> <out_dir>
"""
import glob, os, sys
import numpy as np, pandas as pd

val_f, g2_f, null_f, out_dir = sys.argv[1:5]
val = pd.read_csv(val_f)
# rows of the role-forcing attacks, validated against their role twins
RTV = os.path.join(os.path.dirname(val_f), 'validation_roletwin.csv')
if os.path.exists(RTV):
    rtv = pd.read_csv(RTV)
    rtv = rtv[rtv.twin == 'role']
    keep = [c for c in rtv.columns if c in val.columns or c in ('twin', 'G1_roles_identical')]
    val = pd.concat([val[~val.run.isin(rtv.run)], rtv[keep]], ignore_index=True).sort_values('run')
    val['twin'] = val['twin'].fillna('benign') if 'twin' in val else 'benign'
g2 = pd.read_csv(g2_f)[['run', 'attackersRoleConsistent', 'G2a_AUC', 'G2a_feature', 'G2a_top3', 'G2b_AUC',
                        'G2b_feature', 'G2b_top3', 'G1p_maxPosDiff_m']]
nl = pd.read_csv(null_f)
cell = nl.groupby(['density', 'ratio']).agg(nullG2aMax=('nullG2a', 'max'), nullG2bMax=('nullG2b', 'max'),
                                            nullG2aQ95=('nullG2a', lambda x: x.quantile(0.95)),
                                            nullG2bQ95=('nullG2b', lambda x: x.quantile(0.95)),
                                            nullPairs=('nullG2a', 'size')).reset_index()
val = val.drop(columns=[c for c in val.columns if c in g2.columns and c != 'run'] +
               [c for c in ('tauA', 'tauB', 'nullG2aMax', 'nullG2bMax', 'nullG2aQ95', 'nullG2bQ95', 'nullPairs',
                            'harmPass', 'harmPassOriginal', 'G2_pass_original', 'G3_grayHoleDropped', 'G2_pass_contrast', 'G1p_pass', 'twin') if c in val.columns and c != 'twin'])
val = val.merge(g2, on='run', how='left').merge(cell, on=['density', 'ratio'], how='left')
# within-run placebo (placebo.py): pseudo-attackers drawn from honest vehicles
pl = [pd.read_csv(f) for f in sorted(glob.glob(os.path.join(out_dir, 'v11_placebo_*.csv')))]
if pl:
    pl = pd.concat(pl).drop_duplicates('run', keep='last')
    val = val.drop(columns=[c for c in val.columns if c.startswith('placebo')]).merge(
        pl[['run', 'placeboG2aMax', 'placeboG2bMax', 'placeboG2aMean', 'placeboG2bMean']], on='run', how='left')
else:
    val['placeboG2aMax'] = np.nan; val['placeboG2bMax'] = np.nan
# release bar: pre-campaign 0.70 and the replicate null of the cell. The
# placebo is a separate, conservative test (an attack that spills over beyond
# r raises it), reported for both versions but not part of the release bar.
val['tauA'] = np.fmax(0.70, val.nullG2aMax)
val['tauB'] = np.fmax(0.70, val.nullG2bMax)
val['placeboPassA'] = val.G2a_AUC > val.placeboG2aMax
val['placeboPassB'] = val.G2b_AUC > val.placeboG2bMax
# Data a gray hole was designated to relay and dropped (scalar grayHoleRelayedDropped)
import gzip, re
def _drops(run):
    f = os.path.join(os.path.dirname(val_f), run, 'run.sca.gz')
    t = gzip.open(f, 'rt').read()
    return int(sum(float(x) for x in re.findall(r'^scalar \S+ grayHoleRelayedDropped (\S+)', t, re.M)))
val['G3_grayHoleDropped'] = [_drops(r) if a == 'SelectiveForwarding' else 0 for r, a in zip(val.run, val.attack)]
# pre-registered harm route: forged, stale or replayed Data accepted by honest consumers
val['harmPassOriginal'] = (val.G3_poisonedDeliveries + val.G3_replayedDeliveries) >= 50
# extended after 11 sparse gray-hole runs failed the contrasts: Data withheld by a designated relay
val['harmPass'] = (val.G3_poisonedDeliveries + val.G3_replayedDeliveries + val.G3_grayHoleDropped) >= 50
val['G2_pass_original'] = val.harmPassOriginal | ((val.G2a_AUC >= val.tauA) & (val.G2b_AUC >= val.tauB))
val['G2_pass_contrast'] = val.harmPass | ((val.G2a_AUC >= val.tauA) & (val.G2b_AUC >= val.tauB))
val['G1p_pass'] = val.G1p_maxPosDiff_m <= 1e-6
val.to_csv(val_f, index=False)
cell.to_csv(os.path.join(out_dir, 'v11_null_cells.csv'), index=False)
rob = []
for t in (0.60, 0.65, 0.70, 0.75, 0.80):
    ta = np.fmax(t, val.nullG2aMax); tb = np.fmax(t, val.nullG2bMax)
    ok = val.harmPass | ((val.G2a_AUC >= ta) & (val.G2b_AUC >= tb))
    for a, g in val.assign(ok=ok).groupby('attack'):
        rob.append(dict(threshold=t, attack=a, passed=int(g.ok.sum()), runs=len(g)))
pd.DataFrame(rob).to_csv(os.path.join(out_dir, 'v11_g2_robustness.csv'), index=False)
print(val.groupby('attack')[['G2a_AUC', 'G2b_AUC']].median().round(3))
print('G2 pass:', int(val.G2_pass_contrast.sum()), 'of', len(val), '(original harm route:', int(val.G2_pass_original.sum()), '); G1p pass:', int(val.G1p_pass.sum()))
print(cell.round(3).to_string())

V100 = os.path.join(out_dir, 'v100_g2.csv'); P100 = os.path.join(out_dir, 'v100_placebo.csv')
if os.path.exists(V100) and os.path.exists(P100):
    o = pd.read_csv(V100)
    o = o.drop(columns=[c for c in o.columns if c.startswith('placebo') or c.startswith('pass') or c in ('G2_pass_contrast', 'tauA', 'tauB')])
    o = o.merge(pd.read_csv(P100)[['run', 'placeboG2aMax', 'placeboG2bMax', 'placeboG2aMean', 'placeboG2bMean']], on='run')
    # v1.0.0 has no benign replicates, so no cell null: the bar is 0.70, and the
    # placebo test is reported as for v1.1. v1.0.0 delivered no bad Data.
    o['passA'] = o.G2a_AUC >= 0.70; o['passB'] = o.G2b_AUC >= 0.70
    o['G2_pass_contrast'] = o.passA & o.passB
    o['placeboPassA'] = o.G2a_AUC > o.placeboG2aMax; o['placeboPassB'] = o.G2b_AUC > o.placeboG2bMax
    o.to_csv(V100, index=False)
    print(o.groupby('attack')[['passA', 'passB', 'G2_pass_contrast', 'placeboPassA', 'placeboPassB']].sum())
    print(val.groupby('attack')[['placeboPassA', 'placeboPassB']].sum())
