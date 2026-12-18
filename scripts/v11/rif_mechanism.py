"""How the routing flood acts on honest vehicles: broadcast fallback and FIB size
in the attack window (70 s to 240 s, full windows only) against the benign twin.
Usage: rif_mechanism.py <datasets/v11> <out.csv>"""
import glob, os, sys
import pandas as pd
cols = ['timestamp', 'isAttackerNode', 'broadcastFallbackRatio', 'fibSize', 'fibBestChangeRate']
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], 'RoutingInfoFlood_*', 'nodeview.csv.gz'))):
    tag = f.split(os.sep)[-2]; _, d, r, s = tag.split('_')
    w = lambda x: x[(x.timestamp >= 70) & (x.timestamp < 240)]
    a = w(pd.read_csv(f, usecols=cols)); a = a[a.isAttackerNode == 0]
    b = w(pd.read_csv(os.path.join(sys.argv[1], f'Benign_{d}_{s}', 'nodeview.csv.gz'), usecols=cols))
    rows.append(dict(run=tag, bcAttack=a.broadcastFallbackRatio.mean(), bcBenign=b.broadcastFallbackRatio.mean(),
                     fibAttack=a.fibSize.mean(), fibBenign=b.fibSize.mean(),
                     churnAttack=a.fibBestChangeRate.mean(), churnBenign=b.fibBestChangeRate.mean()))
pd.DataFrame(rows).to_csv(sys.argv[2], index=False)
