#!/usr/bin/env python3
"""
fold_rotation.py - variability of the trace and density splits across folds.

The fixed splits of benchmark.py leave 6 (trace split) and 2 (density split)
independent (trace, density) cells in the test set, too few for a cluster
bootstrap to show how much a score depends on which traces were held out. Here
the roles of the five traces rotate (train on two, test on two; five
folds) and the held-out density rotates (three folds); each fold reports the
AUC, and the spread over folds gives a t interval (folds share traces, so
the interval describes the spread over folds, not independent samples). Rows (timestamp >= 40),
features (the 78 of benchmark.py), row subsampling and the three models are
those of benchmark.py. The table is read one column at a time into a float32
matrix, so the run fits in about 8 GB.

Usage: fold_rotation.py <tables_dir> <out_dir>
"""
import json, os, sys, time
import numpy as np, pandas as pd, pyarrow.parquet as pq, pyarrow.compute as pc
from scipy import stats
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score

tables, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
rng = np.random.default_rng(7)
path = os.path.join(tables, 'nodeview.parquet')
here = os.path.dirname(os.path.abspath(__file__))
FEATS = json.load(open(os.path.join(here, '..', '..', 'release_v11', 'stage', 'results', 'v11_bench', 'features.json')))

ts = pq.read_table(path, columns=['timestamp']).column(0)
keep = np.asarray(pc.greater_equal(ts, 40)).astype(bool)
del ts
def col(c):
    return np.asarray(pq.read_table(path, columns=[c]).column(0).to_numpy(zero_copy_only=False))[keep]
seed = col('seed').astype(np.int64)
dens = col('density').astype(str)
y_all = col('isAttack').astype(np.int8)
X_all = np.empty((len(seed), len(FEATS)), dtype=np.float32)
for j, c in enumerate(FEATS):
    X_all[:, j] = col(c).astype(np.float32)
np.nan_to_num(X_all, copy=False, nan=0.0, posinf=0.0, neginf=0.0)
print(len(seed), 'rows,', len(FEATS), 'features', flush=True)
FI = {c: i for i, c in enumerate(FEATS)}
MAGSI = ['interestRate', 'relayTxRate', 'packetDropRate', 'dataRate', 'txDataRate',
         'pitSatisfactionRate', 'ownSatisfactionRatio', 'pitSize', 'pitOccupancy']
MI = [FI[c] for c in MAGSI]
MAXNEG = MAXPOS = 300000


def subsample(idx, max_neg, max_pos=None):
    pos = idx[y_all[idx] == 1]; neg = idx[y_all[idx] == 0]
    if max_pos and len(pos) > max_pos:
        pos = rng.choice(pos, max_pos, replace=False)
    if len(neg) > max_neg:
        neg = rng.choice(neg, max_neg, replace=False)
    return np.sort(np.r_[pos, neg])


def fit(model, tr):
    if model == 'HGB':
        m = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63,
                                           class_weight='balanced', random_state=7).fit(X_all[tr], y_all[tr])
        return lambda ix: m.predict_proba(X_all[ix])[:, 1]
    if model == 'RF':
        m = RandomForestClassifier(n_estimators=200, min_samples_leaf=5, n_jobs=-1,
                                   class_weight='balanced_subsample', random_state=7).fit(X_all[tr], y_all[tr])
        return lambda ix: m.predict_proba(X_all[ix])[:, 1]
    m = RandomForestClassifier(n_estimators=200, n_jobs=-1, class_weight='balanced_subsample',
                               random_state=7).fit(X_all[tr][:, MI], y_all[tr])
    return lambda ix: m.predict_proba(X_all[ix][:, MI])[:, 1]


def predict(f, te, chunk=2_000_000):
    return np.concatenate([f(te[i:i + chunk]) for i in range(0, len(te), chunk)])


def trace_fold(k):
    t = [(k + j) % 5 + 1 for j in range(5)]
    return (np.where(np.isin(seed, t[:2]))[0], np.where(np.isin(seed, t[3:]))[0], 'train %s%s test %s%s' % (t[0], t[1], t[3], t[4]))


def density_fold(d):
    other = dens != d
    return (np.where(other & (seed <= 2))[0], np.where((dens == d) & (seed >= 4))[0], 'test %s' % d)


res = []
FOLDS = [('trace', trace_fold(k)) for k in range(5)] + [('density', density_fold(d)) for d in ['high', 'med', 'low']]
for sp, (tr, te, tag) in FOLDS:
    trs = subsample(tr, MAXNEG, MAXPOS)
    for mdl in ['Magsi-RF', 'RF', 'HGB']:
        t0 = time.time()
        f = fit(mdl, trs)
        st = predict(f, te)
        res.append(dict(split=sp, fold=tag, model=mdl, AUC=roc_auc_score(y_all[te], st),
                        testRows=len(te), seconds=round(time.time() - t0, 1)))
        print(res[-1], flush=True)
        pd.DataFrame(res).to_csv(os.path.join(out, 'fold_rotation.csv'), index=False)

R = pd.DataFrame(res)
summ = []
for (sp, mdl), g in R.groupby(['split', 'model']):
    a = g.AUC.values; n = len(a); m = a.mean(); se = a.std(ddof=1) / np.sqrt(n); q = stats.t.ppf(0.975, n - 1)
    summ.append(dict(split=sp, model=mdl, folds=n, mean=m, sd=a.std(ddof=1), lo=m - q * se, hi=m + q * se,
                     min=a.min(), max=a.max()))
pd.DataFrame(summ).to_csv(os.path.join(out, 'fold_rotation_summary.csv'), index=False)
P = R.pivot_table(index=['split', 'fold'], columns='model', values='AUC')
pairs = []
for sp in ['trace', 'density']:
    for a_, b_ in [('HGB', 'Magsi-RF'), ('HGB', 'RF')]:
        d = (P.loc[sp][a_] - P.loc[sp][b_]).values; n = len(d)
        q = stats.t.ppf(0.975, n - 1); se = d.std(ddof=1) / np.sqrt(n)
        pairs.append(dict(split=sp, diff='%s - %s' % (a_, b_), mean=d.mean(), lo=d.mean() - q * se,
                          hi=d.mean() + q * se, positiveFolds=int((d > 0).sum()), folds=n))
pd.DataFrame(pairs).to_csv(os.path.join(out, 'fold_rotation_pairs.csv'), index=False)
print(pd.DataFrame(summ).round(4).to_string()); print(pd.DataFrame(pairs).round(4).to_string()); print('done')
