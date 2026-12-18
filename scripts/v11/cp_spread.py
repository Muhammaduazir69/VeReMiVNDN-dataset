#!/usr/bin/env python3
"""Content poisoning: does forged Data reach honest vehicles with no poisoner
in range? Per run, the share of in-window honest vehicle-seconds with
unsignedDataRatio > 0, for exposed and unexposed vehicles, and in the twin.
Usage: cp_spread.py <campaign_dir> <out_csv>"""
import glob, os, sys
from multiprocessing import Pool
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import exposure
camp, out = sys.argv[1:3]


def one(tag):
    _, dens, ratio, seed = tag.split('_')
    v = pd.read_csv(os.path.join(camp, tag, 'nodeview.csv.gz'), usecols=['timestamp', 'nodeId', 'positionX', 'positionY', 'unsignedDataRatio'])
    b = pd.read_csv(os.path.join(camp, 'Benign_%s_%s' % (dens, seed), 'nodeview.csv.gz'), usecols=['timestamp', 'nodeId', 'unsignedDataRatio'])
    att = pd.read_csv(os.path.join(camp, tag, 'nodes.csv')).query('isAttackerNode == 1').nodeId
    w = v[v.timestamp.between(60, 239)].copy(); w['exp'] = exposure(w, att, 800.0).values
    h = w[~w.nodeId.isin(att)]; bw = b[b.timestamp.between(60, 239) & ~b.nodeId.isin(att)]
    return dict(run=tag, exposedShare=(h[h.exp].unsignedDataRatio > 0).mean(),
                unexposedShare=(h[~h.exp].unsignedDataRatio > 0).mean(), benignShare=(bw.unsignedDataRatio > 0).mean())


tags = sorted(os.path.basename(p) for p in glob.glob(os.path.join(camp, 'ContentPoisoning_*')))
with Pool(2) as p:
    pd.DataFrame(p.map(one, tags)).to_csv(out, index=False)
print(pd.read_csv(out).describe().round(3))
