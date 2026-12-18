"""Lemma 2 check with the recorded geometry.

For every benign run, take vehicle positions every 5 s, form all ordered pairs
closer than the communication range, and average 1 - p_d(d) with the p_d of
V11Common.h. This is the loss share Lemma 2 predicts below a CBR of 0.3 when
the uniform-disk placement is replaced by the placement the trace produces.
Usage: geom_loss.py <datasets/v11> <out.csv>
"""
import glob, os, sys
import numpy as np, pandas as pd

R = 800.0

def p_dist(d):
    t = np.clip((d - R / 2) / (R / 2), 0, 1)
    return np.where(d <= R / 2, 1.0, 1 - 0.7 * t * t)

rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], 'Benign_*', 'nodeview.csv.gz'))):
    tag = f.split(os.sep)[-2]
    v = pd.read_csv(f, usecols=['timestamp', 'nodeId', 'positionX', 'positionY', 'interestRate',
                                'annTxRate', 'relayTxRate', 'txDataRate', 'faceUtilization'])
    # frames per second sent: 10 Hz beacons plus Interests, announcements, relays and Data
    v['tx'] = 10.0 + v[['interestRate', 'annTxRate', 'relayTxRate', 'txDataRate']].fillna(0).sum(1)
    lost = 0.0; n = 0; near = 0; wl = 0.0; wn = 0.0; cl = 0.0; cn = 0.0
    for _, g in v[v.timestamp % 5 == 0].groupby('timestamp'):
        P = g[['positionX', 'positionY']].to_numpy(float)
        D = np.sqrt(((P[:, None, :] - P[None, :, :]) ** 2).sum(-1))
        msk = (D > 0) & (D < R)
        d = D[msk]
        lost += (1 - p_dist(d)).sum(); n += d.size; near += (d <= R / 2).sum()
        w = np.broadcast_to(g.tx.to_numpy(float)[:, None], D.shape)[msk]     # row = sender
        wl += (w * (1 - p_dist(d))).sum(); wn += w.sum()
        # as the simulator counts it: only receivers (columns) whose load is below 0.3
        low = np.broadcast_to((g.faceUtilization.to_numpy(float) < 0.3)[None, :], D.shape)[msk]
        cl += (w * (1 - p_dist(d)) * low).sum(); cn += (w * low).sum()
    _, dens, seed = tag.split('_')
    rows.append(dict(density=dens, seed=seed, pairs=n, predLoss=lost / n, predLossTxWeighted=wl / wn, predLossLowLoadRx=cl / cn,
                     nearShare=near / n))
    print(rows[-1], flush=True)
pd.DataFrame(rows).to_csv(sys.argv[2], index=False)
