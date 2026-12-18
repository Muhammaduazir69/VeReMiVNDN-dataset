"""Identity-only probe of the benchmark (trace split, rows inside the attack
window), computed alone so the full benchmark need not be rerun. Settings are
those of benchmark.py: HGB as fit_hgb, 300k negatives and 300k positives for
training, F1-optimal threshold on seed 3, run-level bootstrap CI.
Replaces the HGB-identity row of <bench_dir>/benchmark.csv.
Usage: identity_probe.py <tables_dir> <bench_dir>"""
import os, sys
import numpy as np, pandas as pd, pyarrow.parquet as pq
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score, average_precision_score, f1_score

tables, bench = sys.argv[1:3]
rng = np.random.default_rng(7)
cols = ['run', 'scenario', 'density', 'seed', 'timestamp', 'nodeId', 'entryTime', 'timeSinceEntry', 'isAttack']
V = pq.read_table(os.path.join(tables, 'nodeview.parquet'), columns=cols,
                  filters=[('timestamp', '>=', 60), ('timestamp', '<', 240)]).to_pandas(strings_to_categorical=True)
X = np.nan_to_num(V[['entryTime', 'timeSinceEntry', 'nodeId']].values.astype(np.float32))
y = V.isAttack.values.astype(np.int8); seed = V.seed.values


def sub(idx, m):
    p, n = idx[y[idx] == 1], idx[y[idx] == 0]
    if len(p) > m: p = rng.choice(p, m, replace=False)
    if len(n) > m: n = rng.choice(n, m, replace=False)
    return np.sort(np.r_[p, n])


tr, va, te = np.where(seed <= 2)[0], np.where(seed == 3)[0], np.where(seed >= 4)[0]
trs, vas = sub(tr, 300000), sub(va, 300000)
m = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63,
                                   class_weight='balanced', random_state=7).fit(X[trs], y[trs])
sv, st = m.predict_proba(X[vas])[:, 1], m.predict_proba(X[te])[:, 1]
qs = np.unique(np.quantile(sv, np.r_[np.linspace(0.5, 0.99, 200), np.linspace(0.99, 0.99999, 200)]))
thr = float(qs[int(np.argmax([f1_score(y[vas], sv > q, zero_division=0) for q in qs]))])
yt = y[te]; pr = st > thr
runs = V.run.cat.codes.values[te]; u, inv = np.unique(runs, return_inverse=True)
edges = np.unique(np.quantile(st, np.linspace(0, 1, 4097)[1:-1])); b = np.searchsorted(edges, st, side='right')
Hp = np.zeros((len(u), len(edges) + 1)); Hn = np.zeros_like(Hp)
np.add.at(Hp, (inv[yt == 1], b[yt == 1]), 1); np.add.at(Hn, (inv[yt == 0], b[yt == 0]), 1)
aucs = []
for _ in range(1000):
    w = np.bincount(rng.integers(0, len(u), len(u)), minlength=len(u)).astype(float)
    P, N = w @ Hp, w @ Hn
    aucs.append(float((P * (np.cumsum(N) - N + 0.5 * N)).sum() / (P.sum() * N.sum())))
# matched: attacker during its attack vs the same vehicle, same seconds, benign run
T = V.iloc[te][['scenario', 'density', 'seed', 'nodeId', 'timestamp', 'isAttack']].copy(); T['s'] = st
A = T[T.isAttack == 1]; B = T[T.scenario == 'Benign'][['density', 'seed', 'nodeId', 'timestamp', 's']]
J = A.merge(B, on=['density', 'seed', 'nodeId', 'timestamp'], suffixes=('', '_b'))
mat = roc_auc_score(np.r_[np.ones(len(J)), np.zeros(len(J))], np.r_[J.s.values, J.s_b.values])
rec = dict(split='trace', model='HGB-identity', held=np.nan, threshold=thr, trainRows=len(trs),
           testRows=len(te), testPos=int(yt.sum()), AUC=roc_auc_score(yt, st),
           AP=average_precision_score(yt, st), F1=f1_score(yt, pr, zero_division=0),
           FPR=float(pr[yt == 0].mean()), AUC_lo=np.percentile(aucs, 2.5), AUC_hi=np.percentile(aucs, 97.5),
           matchedAUC=mat, matchedPairs=len(J), note='rows with 60 <= t < 240')
print(rec)
f = os.path.join(bench, 'benchmark.csv'); bm = pd.read_csv(f)
bm = bm[bm.model != 'HGB-identity']
pd.concat([bm, pd.DataFrame([rec])], ignore_index=True).to_csv(f, index=False)
