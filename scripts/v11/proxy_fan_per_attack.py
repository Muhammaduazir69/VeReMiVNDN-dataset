"""Per-attack AUC of the indicator-set proxy (bench_recent.py) and of its single
indicators, attack rows of one attack against benign rows of the test traces.
Usage: proxy_fan_per_attack.py <nodeview.parquet> <bench_recent dir>"""
import glob, os, sys
import numpy as np, pandas as pd, pyarrow.parquet as pq
from sklearn.metrics import roc_auc_score
t = pq.read_table(sys.argv[1], columns=['scenario', 'isAttack'], filters=[('timestamp', '>=', 40)]).to_pandas()
sc, y = t.scenario.astype(str).values, t.isAttack.values
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[2], 'preds', 'trace_MultiIndicator*.npz'))):
    d = np.load(f); te, s = d['te'], d['s']
    name = os.path.basename(f)[len('trace_'):-len('_all.npz')]
    for a in sorted(set(sc) - {'Benign'}):
        m = (sc[te] == a) | (sc[te] == 'Benign')
        rows.append(dict(model=name, attack=a, AUC=roc_auc_score(y[te][m], s[m])))
pd.DataFrame(rows).to_csv(os.path.join(sys.argv[2], 'per_attack.csv'), index=False)
print(pd.DataFrame(rows).pivot(index='attack', columns='model', values='AUC').round(3))
