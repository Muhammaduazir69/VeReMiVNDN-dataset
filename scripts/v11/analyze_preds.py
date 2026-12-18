#!/usr/bin/env python3
"""
analyze_preds.py - secondary statistics from the saved benchmark scores.

Reads <bench>/meta.parquet (row metadata, in the row order of the scores) and
<bench>/preds/*.npz, and writes <bench>/analysis.csv with:
  pairdiff   paired two-level bootstrap of AUC differences on the trace split
             (same test rows; cells then runs within cells, 1000 draws)
  fpr_exp    false positive rate at the selected threshold among honest rows
             with and without an active attacker in range
  rules      the two classical rules on the attacks they were designed for
             (Interest Flooding and Interest Aggregation runs plus benign runs)
  role       Content Poisoning and Selective Forwarding: a role-only probe
             (score = attacker role) and HGB within the required role
  guard      HGB AUC without the 10 s after each window edge (60-69 s, 240-249 s)
Usage: analyze_preds.py <bench_dir>
"""
import os, sys
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score

bench = sys.argv[1]
M = pd.read_parquet(os.path.join(bench, 'meta.parquet'))
y_all = M.isAttack.values.astype(np.int8)
seed = M.seed.values.astype(np.int64)
dens = pd.Categorical(M.density.astype(str), categories=['low', 'med', 'high']).codes.astype(np.int64)
runc = pd.Categorical(M.run.astype(str)).codes
scen = M.scenario.astype(str).values
rng = np.random.default_rng(11)
rows = []


def P(split, model, held='all'):
    z = np.load(os.path.join(bench, 'preds', '%s_%s_%s.npz' % (split, model, held)))
    return z['te'], z['s'], float(z['thr'])


def hist_setup(idx, scores_list, K=4096):
    runs = runc[idx]
    u, inv = np.unique(runs, return_inverse=True)
    cell = np.zeros(len(u), dtype=np.int64); cell[inv] = seed[idx] * 10 + dens[idx]
    cells = np.unique(cell); members = [np.where(cell == c)[0] for c in cells]
    y = y_all[idx]; H = []
    for s in scores_list:
        e = np.unique(np.quantile(s, np.linspace(0, 1, K + 1)[1:-1])); b = np.searchsorted(e, s, side='right')
        Hp = np.zeros((len(u), len(e) + 1)); Hn = np.zeros_like(Hp)
        np.add.at(Hp, (inv[y == 1], b[y == 1]), 1); np.add.at(Hn, (inv[y == 0], b[y == 0]), 1)
        H.append((Hp, Hn))
    return members, len(u), H


def auc_w(w, Hp, Hn):
    Pp, N = w @ Hp, w @ Hn
    return float((Pp * (np.cumsum(N) - N + 0.5 * N)).sum() / (Pp.sum() * N.sum()))


def draws(members, n, B=1000):
    for _ in range(B):
        w = np.zeros(n)
        for k in rng.integers(0, len(members), len(members)):
            mem = members[k]; np.add.at(w, mem[rng.integers(0, len(mem), len(mem))], 1.0)
        yield w


# paired differences on the trace split
for a, b in [('GRU', 'HGB'), ('MLP', 'HGB'), ('HGB', 'RF'), ('HGB', 'Magsi-RF'), ('Magsi-RF', 'Magsi-KNN')]:
    ta, sa, _ = P('trace', a); tb, sb, _ = P('trace', b)
    assert np.array_equal(ta, tb)
    members, n, H = hist_setup(ta, [sa, sb])
    d = [auc_w(w, *H[0]) - auc_w(w, *H[1]) for w in draws(members, n)]
    point = roc_auc_score(y_all[ta], sa) - roc_auc_score(y_all[ta], sb)
    rows.append(dict(kind='pairdiff', what='%s - %s' % (a, b), value=point,
                     lo=np.percentile(d, 2.5), hi=np.percentile(d, 97.5), p_le0=float(np.mean(np.array(d) <= 0))))

# false positive rate among honest rows, exposed vs not
for mdl in ['Rule-Satisfaction', 'Rule-Poseidon', 'Magsi-RF', 'IForest', 'LR', 'RF', 'HGB', 'MLP', 'GRU']:
    te, s, thr = P('trace', mdl)
    neg = y_all[te] == 0
    ex = M.attackersInRange.values[te] > 0
    att_run = scen[te] != 'Benign'
    for name, sel in (('exposed', neg & ex), ('unexposed_attackrun', neg & ~ex & att_run), ('benign_run', neg & ~att_run)):
        rows.append(dict(kind='fpr', what='%s %s' % (mdl, name), value=float((s[sel] > thr).mean()), n=int(sel.sum())))

# classical rules on the attacks they were designed for
for mdl in ['Rule-Satisfaction', 'Rule-Poseidon', 'HGB']:
    te, s, _ = P('trace', mdl)
    for att in ['InterestFlooding', 'InterestAggregation']:
        sel = (scen[te] == att) | (scen[te] == 'Benign')
        rows.append(dict(kind='rules', what='%s on %s' % (mdl, att), value=roc_auc_score(y_all[te][sel], s[sel])))

# role: Content Poisoning (producer) and Selective Forwarding (forwarder)
role = M.role.astype(str).values
for att, rl in [('ContentPoisoning', 'producer'), ('SelectiveForwarding', 'forwarder')]:
    te, s, _ = P('trace', 'HGB')
    sel = scen[te] == att
    yy = y_all[te][sel]
    rows.append(dict(kind='role', what='role-only probe, %s' % att,
                     value=roc_auc_score(yy, (role[te][sel] == rl).astype(float))))
    rows.append(dict(kind='role', what='HGB, %s, all rows' % att, value=roc_auc_score(yy, s[sel])))
    w = sel & (role[te] == rl)
    rows.append(dict(kind='role', what='HGB, %s, %s rows only' % (att, rl),
                     value=roc_auc_score(y_all[te][w], s[w]), n=int(w.sum()), pos=int(y_all[te][w].sum())))

# guard band at the window edges
te, s, _ = P('trace', 'HGB')
t = M.timestamp.values[te]
keep = ~(((t >= 60) & (t < 70)) | ((t >= 240) & (t < 250)))
rows.append(dict(kind='guard', what='HGB trace, all rows', value=roc_auc_score(y_all[te], s)))
rows.append(dict(kind='guard', what='HGB trace, without 10 s after each window edge',
                 value=roc_auc_score(y_all[te][keep], s[keep])))

out = pd.DataFrame(rows)
out.to_csv(os.path.join(bench, 'analysis.csv'), index=False)
print(out.round(4).to_string())
