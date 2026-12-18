#!/usr/bin/env python3
"""
split_effect.py - how much a random row split inflates a score, with the test
rows held fixed.

Test vehicles: a random half of the vehicles (density, trace, nodeId) of
traces 4 and 5. Test rows: a random half of their rows, fixed for all three
training sets, which differ only in what they add:
  trace    traces 1-2 only                      (no test trace in training)
  vehicle  + all rows of the other vehicles of traces 4-5   (same traces,
             other vehicles: the effect of trace shift)
  row      + the other half of the test vehicles' own rows   (same vehicles,
             other seconds: the effect of the random row split)
Differences vehicle - trace and row - vehicle separate the two effects.
CIs: paired two-level bootstrap over (trace, density) cells and runs.
Usage: split_effect.py <tables_dir> <out_csv>
"""
import json, os, sys
import numpy as np, pandas as pd, pyarrow as pa, pyarrow.parquet as pq
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score

tables, out = sys.argv[1:3]
rng = np.random.default_rng(23)
FEATS = json.load(open(os.path.join(os.path.dirname(out), 'v11_bench', 'features.json')))
MAGSI = ['interestRate', 'relayTxRate', 'packetDropRate', 'dataRate', 'txDataRate',
         'pitSatisfactionRate', 'ownSatisfactionRatio', 'pitSize', 'pitOccupancy']
meta = ['run', 'density', 'seed', 'nodeId', 'timestamp', 'isAttack']
t = pq.read_table(os.path.join(tables, 'nodeview.parquet'), columns=meta + FEATS, filters=[('timestamp', '>=', 40)])
t = t.cast(pa.schema([pa.field(f.name, pa.float32()) if pa.types.is_float64(f.type) else f for f in t.schema]))
V = t.to_pandas(strings_to_categorical=True); del t
X = np.nan_to_num(V[FEATS].values.astype(np.float32)); V = V[meta]
y = V.isAttack.values.astype(np.int8)
seed = V.seed.values.astype(np.int64)
dens = pd.Categorical(V.density.astype(str), categories=['low', 'med', 'high']).codes.astype(np.int64)
veh = seed * 10_000_000 + dens * 1_000_000 + V.nodeId.values.astype(np.int64)

late = np.isin(seed, [4, 5])
uv = np.unique(veh[late])
test_veh = set(rng.choice(uv, len(uv) // 2, replace=False).tolist())
is_tv = np.fromiter((v in test_veh for v in veh), bool, len(veh)) & late
tv_rows = np.where(is_tv)[0]
half = rng.random(len(tv_rows)) < 0.5
TEST, OWN = tv_rows[half], tv_rows[~half]
TRAIN = {'trace': np.where(seed <= 2)[0]}
TRAIN['vehicle'] = np.r_[TRAIN['trace'], np.where(late & ~is_tv)[0]]
TRAIN['row'] = np.r_[TRAIN['vehicle'], OWN]


def sub(idx, m=300000):
    p, n = idx[y[idx] == 1], idx[y[idx] == 0]
    if len(p) > m: p = rng.choice(p, m, replace=False)
    if len(n) > m: n = rng.choice(n, m, replace=False)
    return np.sort(np.r_[p, n])


MODELS = {
    'HGB': (lambda: HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63,
                                                   class_weight='balanced', random_state=7), FEATS),
    'Magsi-RF': (lambda: RandomForestClassifier(n_estimators=200, n_jobs=-1, class_weight='balanced_subsample',
                                                random_state=7), MAGSI),
}
FI = {c: i for i, c in enumerate(FEATS)}
scores = {}
for mname, (mk, cols) in MODELS.items():
    ci = [FI[c] for c in cols]
    for sp, idx in TRAIN.items():
        tr = sub(idx)
        m = mk().fit(X[tr][:, ci], y[tr])
        scores[(mname, sp)] = m.predict_proba(X[TEST][:, ci])[:, 1]
        print(mname, sp, len(tr), roc_auc_score(y[TEST], scores[(mname, sp)]), flush=True)

# paired two-level bootstrap on the fixed test rows
runc = pd.Categorical(V.run.astype(str)).codes[TEST]
u, inv = np.unique(runc, return_inverse=True)
cell = np.zeros(len(u), dtype=np.int64); cell[inv] = seed[TEST] * 10 + dens[TEST]
members = [np.where(cell == c)[0] for c in np.unique(cell)]
yt = y[TEST]


def hists(s, K=4096):
    e = np.unique(np.quantile(s, np.linspace(0, 1, K + 1)[1:-1])); b = np.searchsorted(e, s, side='right')
    Hp = np.zeros((len(u), len(e) + 1)); Hn = np.zeros_like(Hp)
    np.add.at(Hp, (inv[yt == 1], b[yt == 1]), 1); np.add.at(Hn, (inv[yt == 0], b[yt == 0]), 1)
    return Hp, Hn


def aucw(w, H):
    P, N = w @ H[0], w @ H[1]
    return float((P * (np.cumsum(N) - N + 0.5 * N)).sum() / (P.sum() * N.sum()))


H = {k: hists(s) for k, s in scores.items()}
W = []
for _ in range(1000):
    w = np.zeros(len(u))
    for k in rng.integers(0, len(members), len(members)):
        mem = members[k]; np.add.at(w, mem[rng.integers(0, len(mem), len(mem))], 1.0)
    W.append(w)
rows = []
for mname in MODELS:
    for sp in TRAIN:
        a = [aucw(w, H[(mname, sp)]) for w in W]
        rows.append(dict(model=mname, train=sp, AUC=roc_auc_score(yt, scores[(mname, sp)]),
                         lo=np.percentile(a, 2.5), hi=np.percentile(a, 97.5)))
    for hi_, lo_ in (('vehicle', 'trace'), ('row', 'vehicle'), ('row', 'trace')):
        d = [aucw(w, H[(mname, hi_)]) - aucw(w, H[(mname, lo_)]) for w in W]
        rows.append(dict(model=mname, train='%s-%s' % (hi_, lo_),
                         AUC=roc_auc_score(yt, scores[(mname, hi_)]) - roc_auc_score(yt, scores[(mname, lo_)]),
                         lo=np.percentile(d, 2.5), hi=np.percentile(d, 97.5)))
pd.DataFrame(rows).to_csv(out, index=False)
print(pd.DataFrame(rows).round(4).to_string())
