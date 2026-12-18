#!/usr/bin/env python3
"""
null_calibration.py - the null of Proposition 2 from benign replicates.

For each trace, the benign run and its replicate (same vehicles and routes,
OMNeT++ seed set + 100) differ only in their random streams. The vehicles
that are attackers at each ratio in the attack runs of that trace are taken
as pseudo-attackers, and their largest single-feature matched AUC over
[60 s, 240 s) is computed exactly as gate G2 computes it for real attackers.

Usage: null_calibration.py <campaign_dir> <replicate_dir> <out_csv>
"""
import glob, os, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import gate_g2
from sklearn.metrics import roc_auc_score

camp, reps, out = sys.argv[1:4]
META = ['timestamp', 'nodeId', 'role', 'entryTime', 'timeSinceEntry', 'isAttackerNode', 'isAttack',
        'attackType', 'attackIntensity', 'attackersInRange', 'attackTypesInRange']


def auc1(a, b):
    y = np.r_[np.ones(len(a)), np.zeros(len(b))]
    x = np.r_[a, b]
    if np.all(x == x[0]):
        return 0.5
    u = roc_auc_score(y, x)
    return max(u, 1 - u)


rows = []
for rd in sorted(glob.glob(os.path.join(reps, 'BenignRep_*'))):
    if not os.path.exists(os.path.join(rd, '.done')):
        continue
    parts = os.path.basename(rd).split('_')
    dens, seed = parts[1], parts[2]
    off = int(parts[3][1:]) if len(parts) > 3 else 100
    B = pd.read_csv(os.path.join(camp, 'Benign_%s_%s' % (dens, seed), 'nodeview.csv.gz'))
    P = pd.read_csv(os.path.join(rd, 'nodeview.csv.gz'))
    feats = [c for c in B.columns if c not in META]
    for ratio in (5, 10, 20):
        mans = glob.glob(os.path.join(camp, '*_%s_r%02d_%s' % (dens, ratio, seed), 'nodes.csv'))
        if not mans:
            continue
        n = pd.read_csv(mans[0])
        att = set(n.loc[n.isAttackerNode == 1, 'nodeId'])
        J = P[P.nodeId.isin(att) & P.timestamp.between(60, 239)].merge(
            B[B.nodeId.isin(att)], on=['nodeId', 'timestamp'], suffixes=('', '_b'))
        if len(J) < 20:
            continue
        best = max((auc1(J[f].values, J[f + '_b'].values), f) for f in feats)
        hon = set(n.loc[n.isAttackerNode == 0, 'nodeId'])
        g = gate_g2(P, B, att, hon, 800.0)
        rows.append(dict(density=dens, seed=seed, offset=off, ratio=ratio, pairs=len(J),
                         nullMaxMatchedAUC=round(best[0], 4), feature=best[1],
                         nullG2a=round(g['a'][0][0], 4), nullG2aFeature=g['a'][0][1],
                         nullG2b=round(g['b'][0][0], 4), nullG2bFeature=g['b'][0][1]))
        print(rows[-1], flush=True)
pd.DataFrame(rows).to_csv(out, index=False)
