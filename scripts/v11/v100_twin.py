#!/usr/bin/env python3
"""Twin-only form of G2 on v1.0.0: per attack run, the largest single-feature
matched AUC of the attackers against themselves in the benign run (the v1.1
release rule before the contrast form). Usage: v100_twin.py <release/data/ml> <out_csv>"""
import glob, os, re, sys
from multiprocessing import Pool
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import auc1
from v100_gate import EXC, load
src, out = sys.argv[1:3]


def one(f):
    att, dens, ratio, seed = re.match(r'Attack\d+_(\w+?)_(low|med|high)_r(\d+)_seed(\d+)\.csv\.gz', os.path.basename(f)).groups()
    a = load(f); b = load(os.path.join(src, 'BenignTraffic_%s_r%s_seed%s.csv.gz' % (dens, ratio, seed)))
    A = a[(a.isAttack == 1) & a.timestamp.between(60, 239)]
    J = A.merge(b, on=['nodeId', 'timestamp'], suffixes=('', '_b'))
    feats = [c for c in a.columns if c in b.columns and np.issubdtype(a[c].dtype, np.number) and c not in EXC]
    best = max(((auc1(J[c].values, J[c + '_b'].values), c) for c in feats), key=lambda x: -1 if np.isnan(x[0]) else x[0])
    return dict(run=os.path.basename(f), attack=att, twinOnlyAUC=round(best[0], 4), twinOnlyFeature=best[1], rows=len(J))


with Pool(3) as p:
    df = pd.DataFrame(p.map(one, sorted(glob.glob(os.path.join(src, 'Attack*.csv.gz')))))
df.to_csv(out, index=False)
print(df.groupby('attack').agg(med=('twinOnlyAUC', 'median'), ge70=('twinOnlyAUC', lambda x: (x >= 0.70).sum())))
