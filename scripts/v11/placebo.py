#!/usr/bin/env python3
"""
placebo.py - within-run placebo for the contrast gate, in both versions.

For each attack run and its twin, K pseudo-attacker sets are drawn at random
from the honest vehicles, each as large as the real attacker set, and G2a and
G2b are recomputed with them in place of the attackers (the real attackers are
left out of every group). Under the hypothesis that the attackers have no
effect, they are exchangeable with random honest vehicles (attackers are drawn
by a hash), so the real contrast beats all K placebo values with probability
1/(K+1). An attack whose effect spreads beyond r raises the placebo too, so the
test is conservative.
A run's real G2a and G2b must exceed the largest placebo value.

Usage:
  placebo.py v11  <campaign_dir> <out_csv> [workers] [roletwin_dir|-] [only,attacks] [skip,attacks]
  placebo.py v100 <release/data/ml> <out_csv> [workers]
"""
import glob, os, re, sys, zlib
from multiprocessing import Pool
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import gate_g2, exposure

ver, src, out = sys.argv[1:4]
NW = int(sys.argv[4]) if len(sys.argv) > 4 else 3
RT = sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] != '-' else None
ONLY = [x for x in sys.argv[6].split(',') if x] if len(sys.argv) > 6 else None
SKIP = sys.argv[7].split(',') if len(sys.argv) > 7 else []
K = 5
EXC = {'timestamp', 'nodeId', 'entryTime', 'timeSinceEntry', 'positionX', 'positionY', 'speed',
       'acceleration', 'direction', 'attackIntensity', 'isAttack', 'attacker_ratio_pct', 'severity', 'vehicles'}


def load100(f):
    d = pd.read_csv(f, low_memory=False)
    d['timestamp'] = np.floor(d.timestamp).astype(int)
    return d.drop_duplicates(['nodeId', 'timestamp'])


def pair(item):
    if ver == 'v100':
        m = re.match(r'Attack\d+_(\w+?)_(low|med|high)_r(\d+)_seed(\d+)\.csv\.gz', os.path.basename(item))
        att, dens, ratio, seed = m.groups()
        a = load100(item)
        b = load100(os.path.join(src, 'BenignTraffic_%s_r%s_seed%s.csv.gz' % (dens, ratio, seed)))
        ids = a[a.timestamp.between(60, 239)].groupby('nodeId').isAttack.max()
        A, H = ids[ids == 1].index.values, ids[ids == 0].index.values
        feats = [c for c in a.columns if c in b.columns and np.issubdtype(a[c].dtype, np.number) and c not in EXC]
        return dict(run=os.path.basename(item), attack=att, density=dens, ratio=int(ratio), seed=int(seed)), a, b, A, H, feats, 500.0
    att, dens, ratio, seed = item.split('_')
    bdir = os.path.join(src, 'Benign_%s_%s' % (dens, seed)); twin = 'benign'
    if RT:
        rt = os.path.join(RT, '%sRoleTwin_%s_%s_%s' % (att, dens, ratio, seed))
        if os.path.exists(os.path.join(rt, '.done')):
            bdir, twin = rt, 'role'
    a = pd.read_csv(os.path.join(src, item, 'nodeview.csv.gz'), low_memory=False)
    b = pd.read_csv(os.path.join(bdir, 'nodeview.csv.gz'), low_memory=False)
    n = pd.read_csv(os.path.join(src, item, 'nodes.csv'))
    A = n.loc[n.isAttackerNode == 1, 'nodeId'].values; H = n.loc[n.isAttackerNode == 0, 'nodeId'].values
    return dict(run=item, twin=twin, attack=att, density=dens, ratio=int(ratio[1:]), seed=int(seed[1:])), a, b, A, H, None, 800.0


def one(item):
    rec, a, b, A, H, feats, r = pair(item)
    rng = np.random.default_rng(zlib.crc32(rec["run"].encode()))
    # Permutation test of 'the attackers have no effect': attackers are drawn by
    # a hash, so under that hypothesis they are exchangeable with random honest
    # vehicles. Only the attackers themselves are removed. Removing also the
    # vehicle-seconds near them was tried and rejected: it moves the placebo to
    # sparser areas and breaks exchangeability (v1.0.0 then 'passed' 57/180).
    a = a[~a.nodeId.isin(A)]
    b = b[~b.nodeId.isin(A)]
    rec['placeboRows'] = int(a.timestamp.between(60, 239).sum())
    # only vehicles present in the window can act as pseudo-attackers
    present = np.intersect1d(H, a.loc[a.timestamp.between(60, 239), 'nodeId'].unique())
    if len(present) < 4:
        rec.update(placeboG2aMax=np.nan, placeboG2aMean=np.nan, placeboG2bMax=np.nan, placeboG2bMean=np.nan)
        return rec
    pa, pb = [], []
    for _ in range(K):
        P = rng.choice(present, min(len(A), len(present) // 2), replace=False)
        Hp = np.setdiff1d(H, P)
        res = gate_g2(a, b, P, Hp, r, feats=feats)
        pa.append(res['a'][0][0]); pb.append(res['b'][0][0])
    if all(np.isnan(pa)) and all(np.isnan(pb)):
        rec.update(placeboG2aMax=np.nan, placeboG2aMean=np.nan, placeboG2bMax=np.nan, placeboG2bMean=np.nan)
        return rec
    rec.update(placeboG2aMax=round(np.nanmax(pa), 4), placeboG2aMean=round(np.nanmean(pa), 4),
               placeboG2bMax=round(np.nanmax(pb), 4), placeboG2bMean=round(np.nanmean(pb), 4))
    print(rec, flush=True)
    return rec


if __name__ == '__main__':
    if ver == 'v100':
        items = sorted(glob.glob(os.path.join(src, 'Attack*.csv.gz')))
    else:
        items = sorted(os.path.basename(p) for p in glob.glob(os.path.join(src, '*'))
                       if os.path.exists(os.path.join(p, '.done')) and not os.path.basename(p).startswith('Benign'))
        items = [t for t in items if (not ONLY or t.split('_')[0] in ONLY) and t.split('_')[0] not in SKIP]
    with Pool(NW) as p:
        rows = p.map(one, items, chunksize=1)
    pd.DataFrame(rows).to_csv(out, index=False)
