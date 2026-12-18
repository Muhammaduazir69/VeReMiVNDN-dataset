#!/usr/bin/env python3
"""Gate G2 (contrast form) applied to the 180 attack runs of v1.0.0, each
against the benign run of the same density, ratio and seed. v1.0.0 has no
designated-attacker flag: attackers are the vehicles with any isAttack row.
Communication range of v1.0.0: 500 m. Usage: v100_gate.py <release/data/ml> <out_csv>"""
import glob, os, re, sys
from multiprocessing import Pool
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import gate_g2

src, out = sys.argv[1:3]
EXC = {'timestamp', 'nodeId', 'entryTime', 'timeSinceEntry', 'positionX', 'positionY', 'speed',
       'acceleration', 'direction', 'attackIntensity', 'isAttack', 'attacker_ratio_pct', 'severity', 'vehicles'}


def load(f):
    d = pd.read_csv(f, low_memory=False)
    d['timestamp'] = np.floor(d.timestamp).astype(int)
    return d.drop_duplicates(['nodeId', 'timestamp'])


def one(f):
    m = re.match(r'Attack\d+_(\w+?)_(low|med|high)_r(\d+)_seed(\d+)\.csv\.gz', os.path.basename(f))
    att, dens, ratio, seed = m.groups()
    a = load(f)
    b = load(os.path.join(src, 'BenignTraffic_%s_r%s_seed%s.csv.gz' % (dens, ratio, seed)))
    ids = a[a.timestamp.between(60, 239)].groupby('nodeId').isAttack.max()
    A, H = ids[ids == 1].index, ids[ids == 0].index
    feats = [c for c in a.columns if c in b.columns and np.issubdtype(a[c].dtype, np.number) and c not in EXC]
    r = gate_g2(a, b, A, H, 500.0, feats=feats)
    rec = dict(run=os.path.basename(f), attack=att, density=dens, ratio=int(ratio), seed=int(seed),
               G2a_AUC=round(r['a'][0][0], 4), G2a_feature=r['a'][0][1],
               G2b_AUC=round(r['b'][0][0], 4), G2b_feature=r['b'][0][1], exposedRows=r['b'][2])
    print(rec, flush=True)
    return rec


if __name__ == '__main__':
    files = sorted(glob.glob(os.path.join(src, 'Attack*.csv.gz')))
    with Pool(int(sys.argv[3]) if len(sys.argv) > 3 else 3) as p:
        rows = p.map(one, files, chunksize=1)
    pd.DataFrame(rows).to_csv(out, index=False)
