#!/usr/bin/env python3
"""
benchmark.py - reference detectors and leakage audits for VeReMiVNDN v1.1.

Task: decide, for one vehicle and one second, whether that vehicle is
attacking (label isAttack). Inputs are the 78 windowed traffic features of
that row only (the 80 telemetry features without positionX and positionY),
or, for the GRU, of that row and the nine before it.

Splits (all except random keep a run, and therefore a vehicle, on one side):
  trace     train on seeds 1-2, select the threshold on seed 3, test on 4-5.
            Seeds are different SUMO traces and different attacker sets.
  density   train on low and medium density seeds 1-2, threshold on low and
            medium seed 3, test on high density seeds 4-5.
  loao      leave one attack out: train on the other seven attacks plus
            benign (seeds 1-2), threshold on seed 3, test on the held-out
            attack plus benign (seeds 4-5).
  random    rows drawn at random (60/10/30), for reference only: it puts
            seconds of the same vehicle on both sides and overstates every
            detector.

Audits:
  identity  a detector given only entryTime, timeSinceEntry and nodeId.
  matched   each test attacker is scored during its attack and, at the same
            seconds, in the benign run of the same trace; the AUC of the two
            score sets says whether the detector reacts to the behavior and
            not to the vehicle.
Confidence intervals: 95 % percentile two-level bootstrap, (trace, density)
cells then runs within cells (1000 draws). Test scores are saved to preds/
with their row metadata in meta.parquet for analyze_preds.py.

Usage: benchmark.py <tables_dir> <out_dir> [--quick]
"""
import json, os, sys, time
import numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, roc_auc_score, f1_score,
                             precision_score, recall_score)
from sklearn.preprocessing import StandardScaler

def read_f32(path, filters=None):
    """Read a parquet table with float64 columns cast to float32 (halves memory)."""
    import pyarrow as pa, pyarrow.parquet as pq
    t = pq.read_table(path, filters=filters)
    t = t.cast(pa.schema([pa.field(f.name, pa.float32()) if pa.types.is_float64(f.type) else f
                          for f in t.schema]))
    return t.to_pandas(strings_to_categorical=True)


tables, out = sys.argv[1], sys.argv[2]
QUICK = '--quick' in sys.argv
os.makedirs(out, exist_ok=True)
rng = np.random.default_rng(7)

V = read_f32(os.path.join(tables, 'nodeview.parquet'), filters=[('timestamp', '>=', 40)])      # 10 s windows fully inside the logged period
META = ['run', 'scenario', 'density', 'ratio', 'seed', 'timestamp', 'nodeId', 'role', 'entryTime',
        'timeSinceEntry', 'isAttackerNode', 'isAttack', 'attackType', 'attackIntensity',
        'attackersInRange', 'attackTypesInRange']
POSITION = ['positionX', 'positionY']
FEATS = [c for c in V.columns if c not in META + POSITION]
IDENT = ['entryTime', 'timeSinceEntry', 'nodeId']
ATTACKS = sorted(s for s in V.scenario.unique() if s != 'Benign')
print(len(V), 'rows,', len(FEATS), 'features,', V.run.nunique(), 'runs', flush=True)
json.dump(FEATS, open(os.path.join(out, 'features.json'), 'w'), indent=0)
y_all = V.isAttack.values.astype(np.int8)
X_all = V[FEATS].values.astype(np.float32)
X_all = np.nan_to_num(X_all, copy=False, nan=0.0, posinf=0.0, neginf=0.0)
V = V.drop(columns=FEATS)        # the matrix holds them now; frees about 6 GB on the full release
V[['run', 'scenario', 'density', 'seed', 'nodeId', 'timestamp', 'isAttack', 'role',
   'attackersInRange', 'isAttackerNode']].to_parquet(os.path.join(out, 'meta.parquet'))   # row order of preds/*.npz


def subsample(idx, max_neg, max_pos=None):
    """All positives (or max_pos), a random max_neg negatives."""
    pos = idx[y_all[idx] == 1]
    neg = idx[y_all[idx] == 0]
    if max_pos and len(pos) > max_pos:
        pos = rng.choice(pos, max_pos, replace=False)
    if len(neg) > max_neg:
        neg = rng.choice(neg, max_neg, replace=False)
    return np.sort(np.r_[pos, neg])


# ---------------------------------------------------------------- models
def fit_lr(Xtr, ytr):
    sc = StandardScaler().fit(Xtr)
    m = LogisticRegression(max_iter=400, class_weight='balanced').fit(sc.transform(Xtr), ytr)
    return lambda X: m.predict_proba(sc.transform(X))[:, 1]


def fit_rf(Xtr, ytr):
    m = RandomForestClassifier(n_estimators=200, min_samples_leaf=5, n_jobs=-1,
                               class_weight='balanced_subsample', random_state=7).fit(Xtr, ytr)
    return lambda X: m.predict_proba(X)[:, 1]


def fit_hgb(Xtr, ytr):
    m = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, max_leaf_nodes=63,
                                       class_weight='balanced', random_state=7).fit(Xtr, ytr)
    return lambda X: m.predict_proba(X)[:, 1]


def fit_mlp(Xtr, ytr):
    import torch, torch.nn as nn
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    torch.manual_seed(7)
    sc = StandardScaler().fit(Xtr)
    Xt = torch.tensor(np.clip(sc.transform(Xtr), -20, 20), dtype=torch.float32, device=dev)
    yt = torch.tensor(ytr, dtype=torch.float32, device=dev)
    net = nn.Sequential(nn.Linear(Xt.shape[1], 256), nn.ReLU(), nn.Dropout(0.2),
                        nn.Linear(256, 128), nn.ReLU(), nn.Dropout(0.2), nn.Linear(128, 1)).to(dev)
    pw = torch.tensor((len(ytr) - ytr.sum()) / max(1, ytr.sum()), device=dev)
    lossf = nn.BCEWithLogitsLoss(pos_weight=pw)
    opt = torch.optim.AdamW(net.parameters(), lr=1e-3, weight_decay=1e-4)
    n = len(Xt)
    for ep in range(8 if not QUICK else 2):
        perm = torch.randperm(n, device=dev)
        net.train()
        for i in range(0, n, 4096):
            b = perm[i:i + 4096]
            opt.zero_grad()
            lossf(net(Xt[b]).squeeze(1), yt[b]).backward()
            opt.step()
    net.eval()

    def pred(X):
        out = []
        with torch.no_grad():
            Z = torch.tensor(np.clip(sc.transform(X), -20, 20), dtype=torch.float32)
            for i in range(0, len(Z), 65536):
                out.append(torch.sigmoid(net(Z[i:i + 65536].to(dev))).squeeze(1).cpu().numpy())
        return np.concatenate(out)
    return pred


MODELS = {'LR': fit_lr, 'RF': fit_rf, 'HGB': fit_hgb, 'MLP': fit_mlp}

# ------------------------------------------------ re-implemented baselines
# Afanasyev et al. (IFIP Networking 2013), satisfaction-based pushback: a node
# whose Interests are not satisfied is suspect. Score = 1 - satisfaction.
# Compagno et al. (IEEE LCN 2013), Poseidon: Interest/Data ratio and PIT
# usage, each against its benign level; score = the larger of the two ratios.
# Both rules get their threshold on the validation seed like every model.
FI = {c: i for i, c in enumerate(FEATS)}


def fit_satisfaction(Xtr, ytr):
    return lambda X: 1.0 - X[:, FI['pitSatisfactionRate']]


def fit_poseidon(Xtr, ytr):
    b = Xtr[ytr == 0]
    m1 = max(1e-6, b[:, FI['interestDataRatio']].mean())
    m2 = max(1e-6, b[:, FI['pitOccupancy']].mean())
    return lambda X: np.maximum(X[:, FI['interestDataRatio']] / m1, X[:, FI['pitOccupancy']] / m2)


# Magsi et al. (Electronics 2023): DT, KNN and RF over nine PIT and
# Interest/Data counters (In/Out Interests, dropped Interests, In/Out Data,
# satisfied Interests, PIT size). The closest v1.1 columns stand in for them.
MAGSI = ['interestRate', 'relayTxRate', 'packetDropRate', 'dataRate', 'txDataRate',
         'pitSatisfactionRate', 'ownSatisfactionRatio', 'pitSize', 'pitOccupancy']
MI = [FI[c] for c in MAGSI]


def fit_magsi(kind):
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.neighbors import KNeighborsClassifier
    def f(Xtr, ytr):
        if kind == 'DT':
            m = DecisionTreeClassifier(class_weight='balanced', min_samples_leaf=5, random_state=7)
        elif kind == 'KNN':
            sc = StandardScaler().fit(Xtr[:, MI])
            k = KNeighborsClassifier(n_neighbors=15, n_jobs=-1).fit(sc.transform(Xtr[:, MI]), ytr)
            return lambda X: k.predict_proba(sc.transform(X[:, MI]))[:, 1]
        else:
            m = RandomForestClassifier(n_estimators=200, n_jobs=-1, class_weight='balanced_subsample',
                                       random_state=7)
        m.fit(Xtr[:, MI], ytr)
        return lambda X: m.predict_proba(X[:, MI])[:, 1]
    return f


# Isolation Forest (Liu, Ting and Zhou, ICDM 2008), trained on benign rows
# only: the unsupervised reference, which needs no attack labels.
def fit_iforest(Xtr, ytr):
    from sklearn.ensemble import IsolationForest
    m = IsolationForest(n_estimators=300, max_samples=4096, random_state=7, n_jobs=-1).fit(Xtr[ytr == 0])
    return lambda X: -m.score_samples(X)


MODELS.update({'Rule-Satisfaction': fit_satisfaction, 'Rule-Poseidon': fit_poseidon,
               'Magsi-DT': fit_magsi('DT'), 'Magsi-KNN': fit_magsi('KNN'), 'Magsi-RF': fit_magsi('RF'),
               'IForest': fit_iforest})


# --------------------------------------------- sequence model (GRU, 10 s)
SEQ = 10
order = np.lexsort((V.timestamp.values, V.nodeId.values, V.run.cat.codes.values))
key = V.run.cat.codes.values.astype(np.int64) * 100000 + V.nodeId.values
pos_in_order = np.empty(len(V), dtype=np.int64)
pos_in_order[order] = np.arange(len(V))


def seq_index(idx):
    """For each row, the row indices of its previous SEQ-1 seconds (same run and
    vehicle), padded with the row itself at the start of a track."""
    p = pos_in_order[idx]
    cols = []
    for k in range(SEQ - 1, -1, -1):
        q = np.maximum(p - k, 0)
        r = order[q]
        ok = key[r] == key[idx]
        cols.append(np.where(ok, r, idx))
    return np.stack(cols, axis=1)


def fit_gru(tr_idx):
    import torch, torch.nn as nn
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    torch.manual_seed(7)
    sc = StandardScaler().fit(X_all[tr_idx])
    mu = torch.tensor(sc.mean_, dtype=torch.float32, device=dev)
    sd = torch.tensor(sc.scale_, dtype=torch.float32, device=dev)
    XA = torch.from_numpy(X_all)       # shares memory with X_all, stays on the host

    class Net(nn.Module):
        def __init__(s, d):
            super().__init__()
            s.gru = nn.GRU(d, 96, batch_first=True)
            s.head = nn.Sequential(nn.Linear(96, 64), nn.ReLU(), nn.Linear(64, 1))

        def forward(s, x):
            h, _ = s.gru(x)
            return s.head(h[:, -1]).squeeze(1)
    net = Net(X_all.shape[1]).to(dev)

    def batch(ix):
        S = seq_index(ix)
        x = XA[torch.from_numpy(S)].to(dev)
        return torch.clamp((x - mu) / sd, -20, 20)
    ytr = y_all[tr_idx]
    pw = torch.tensor((len(ytr) - ytr.sum()) / max(1, ytr.sum()), device=dev)
    lossf = nn.BCEWithLogitsLoss(pos_weight=pw)
    opt = torch.optim.AdamW(net.parameters(), lr=1e-3, weight_decay=1e-4)
    for ep in range(5 if not QUICK else 1):
        perm = rng.permutation(tr_idx)
        net.train()
        for i in range(0, len(perm), 2048):
            b = perm[i:i + 2048]
            opt.zero_grad()
            lossf(net(batch(b)), torch.tensor(y_all[b], dtype=torch.float32, device=dev)).backward()
            opt.step()
    net.eval()

    def pred(idx):
        res = []
        with torch.no_grad():
            for i in range(0, len(idx), 16384):
                res.append(torch.sigmoid(net(batch(idx[i:i + 16384]))).cpu().numpy())
        return np.concatenate(res)
    return pred


# ------------------------------------------------------------- metrics
def best_threshold(y, s):
    qs = np.unique(np.quantile(s, np.r_[np.linspace(0.5, 0.99, 200), np.linspace(0.99, 0.99999, 200)]))
    f = [f1_score(y, s > q, zero_division=0) for q in qs]
    return float(qs[int(np.argmax(f))])


def metrics(y, s, thr):
    p = s > thr
    return dict(AUC=roc_auc_score(y, s) if 0 < y.sum() < len(y) else np.nan,
                AP=average_precision_score(y, s) if y.sum() else np.nan,
                F1=f1_score(y, p, zero_division=0), P=precision_score(y, p, zero_division=0),
                R=recall_score(y, p, zero_division=0),
                FPR=float(p[y == 0].mean()) if (y == 0).any() else np.nan)


def boot_ci(idx, s, B=1000, K=4096):
    """Percentile CI of the AUC from a two-level (hierarchical) bootstrap.

    The independent units are the (trace, density) cells: all runs of one cell
    share vehicles, mobility and nested attacker sets. Each draw resamples
    cells with replacement and then runs within each drawn cell with
    replacement (Field and Welsh 2007). Scores are mapped to K global quantile
    bins and each run keeps histograms of its positive and negative scores, so
    a draw's AUC is exact up to ties inside a bin.
    """
    runs = V.run.cat.codes.values[idx]
    u, inv = np.unique(runs, return_inverse=True)
    cell_of_run = np.zeros(len(u), dtype=np.int64)
    ck = (seed[idx].astype(np.int64) * 10 + dens_code[idx])
    cell_of_run[inv] = ck
    cells = np.unique(cell_of_run)
    members = [np.where(cell_of_run == c)[0] for c in cells]
    edges = np.unique(np.quantile(s, np.linspace(0, 1, K + 1)[1:-1]))
    b = np.searchsorted(edges, s, side='right')
    nb = len(edges) + 1
    y = y_all[idx]
    Hp = np.zeros((len(u), nb)); Hn = np.zeros((len(u), nb))
    np.add.at(Hp, (inv[y == 1], b[y == 1]), 1)
    np.add.at(Hn, (inv[y == 0], b[y == 0]), 1)
    aucs = []
    for _ in range(B if not QUICK else 50):
        w = np.zeros(len(u))
        for k in rng.integers(0, len(cells), len(cells)):
            mem = members[k]
            np.add.at(w, mem[rng.integers(0, len(mem), len(mem))], 1.0)
        P = w @ Hp; N = w @ Hn
        tp, tn = P.sum(), N.sum()
        if tp and tn:
            below = np.cumsum(N) - N
            aucs.append(float((P * (below + 0.5 * N)).sum() / (tp * tn)))
    return np.percentile(aucs, [2.5, 97.5]).tolist() if aucs else [np.nan, np.nan]


def matched_auc(test_idx, s):
    """Attacker during its attack vs the same vehicle, same seconds, benign run."""
    T = V.iloc[test_idx][['run', 'scenario', 'density', 'seed', 'nodeId', 'timestamp', 'isAttack']].copy()
    T['s'] = s
    A = T[T.isAttack == 1]
    B = T[T.scenario == 'Benign'][['density', 'seed', 'nodeId', 'timestamp', 's']]
    J = A.merge(B, on=['density', 'seed', 'nodeId', 'timestamp'], suffixes=('', '_b'))
    if len(J) < 50:
        return np.nan, 0
    y = np.r_[np.ones(len(J)), np.zeros(len(J))]
    return roc_auc_score(y, np.r_[J.s.values, J.s_b.values]), len(J)


# -------------------------------------------------------------- splits
seed = V.seed.values
dens = V.density.astype(str).values
scen = V.scenario.astype(str).values
dens_code = pd.Categorical(dens, categories=['low', 'med', 'high']).codes.astype(np.int64)


def split(name, held=None):
    if name == 'trace':
        return np.where(seed <= 2)[0], np.where(seed == 3)[0], np.where(seed >= 4)[0]
    if name == 'density':
        lowmed = dens != 'high'
        return (np.where(lowmed & (seed <= 2))[0], np.where(lowmed & (seed == 3))[0],
                np.where(~lowmed & (seed >= 4))[0])
    if name == 'loao':
        other = scen != held
        return (np.where(other & (seed <= 2))[0], np.where(other & (seed == 3))[0],
                np.where(((scen == held) | (scen == 'Benign')) & (seed >= 4))[0])
    if name == 'random':
        idx = rng.permutation(len(V))
        a, b = int(0.6 * len(idx)), int(0.7 * len(idx))
        return np.sort(idx[:a]), np.sort(idx[a:b]), np.sort(idx[b:])


MAXNEG = 300000 if not QUICK else 20000
MAXPOS = 300000 if not QUICK else 20000
rows, preds = [], {}


def evaluate(split_name, model, tr, va, te, held='', Xsel=None):
    t0 = time.time()
    trs = subsample(tr, MAXNEG, MAXPOS)
    vas = subsample(va, MAXNEG)
    if model == 'GRU':
        f = fit_gru(trs)
        sv, st = f(vas), f(te)
    else:
        X = X_all if Xsel is None else Xsel
        f = MODELS[model](X[trs], y_all[trs])
        sv, st = f(X[vas]), f(X[te])
    thr = best_threshold(y_all[vas], sv)
    m = metrics(y_all[te], st, thr)
    m['AUC_lo'], m['AUC_hi'] = boot_ci(te, st)
    m['matchedAUC'], m['matchedPairs'] = matched_auc(te, st)
    per = {}
    for a in ATTACKS:
        sel = (scen[te] == a)
        if (y_all[te][sel] == 1).any():
            per['R_' + a] = float((st[sel & (y_all[te] == 1)] > thr).mean())
    rec = dict(split=split_name, model=model, held=held, threshold=thr,
               trainRows=len(trs), testRows=len(te), testPos=int(y_all[te].sum()),
               seconds=round(time.time() - t0, 1), **m, **per)
    rows.append(rec)
    preds[(split_name, model, held)] = (te, st)
    os.makedirs(os.path.join(out, 'preds'), exist_ok=True)
    np.savez_compressed(os.path.join(out, 'preds', '%s_%s_%s.npz' % (split_name, model, held or 'all')),
                        te=te.astype(np.int64), s=st.astype(np.float32), thr=thr)
    print({k: (round(v, 4) if isinstance(v, float) else v) for k, v in rec.items()
           if k in ('split', 'model', 'held', 'AUC', 'AUC_lo', 'AUC_hi', 'AP', 'F1', 'FPR', 'matchedAUC', 'seconds')},
          flush=True)
    pd.DataFrame(rows).to_csv(os.path.join(out, 'benchmark.csv'), index=False)


models = ['Rule-Satisfaction', 'Rule-Poseidon', 'Magsi-DT', 'Magsi-KNN', 'Magsi-RF', 'IForest',
          'LR', 'RF', 'HGB', 'MLP', 'GRU']
for sp in ['trace', 'density', 'random']:
    tr, va, te = split(sp)
    for mdl in models:
        if sp == 'random' and mdl not in ('Magsi-RF', 'RF', 'HGB'):
            continue
        if sp == 'density' and mdl in ('Magsi-DT', 'Magsi-KNN'):
            continue
        evaluate(sp, mdl, tr, va, te)

# identity audit: only who the vehicle is and when it entered
# Only rows inside the attack window (60 s to 240 s): outside it no row is an
# attack row, and entryTime + timeSinceEntry would recover the timestamp.
XI = np.nan_to_num(V[IDENT].values.astype(np.float32))
inwin = (V.timestamp.values >= 60) & (V.timestamp.values < 240)
tr, va, te = (i[inwin[i]] for i in split('trace'))
MODELS['HGB-identity'] = fit_hgb
evaluate('trace', 'HGB-identity', tr, va, te, Xsel=XI)

# leave one attack out (binary detector meets an attack it never saw)
for a in ATTACKS:
    tr, va, te = split('loao', a)
    if (y_all[te] == 1).sum() and (y_all[tr] == 1).sum():
        evaluate('loao', 'HGB', tr, va, te, held=a)

# per-attack, per-ratio and per-density view of the trace split, HGB
te, st = preds[('trace', 'HGB', '')]
thr = [r for r in rows if r['split'] == 'trace' and r['model'] == 'HGB'][0]['threshold']
T = V.iloc[te][['scenario', 'density', 'ratio']].copy()
T['y'], T['s'] = y_all[te], st
B = T[T.scenario == 'Benign']
cells = []
for (a, d, r), g in T[T.scenario != 'Benign'].groupby(['scenario', 'density', 'ratio'], observed=True):
    ref = pd.concat([g, B[B.density == d]])
    pos = g[g.y == 1]
    if len(pos) == 0:
        continue
    cells.append(dict(attack=a, density=d, ratio=r, positives=len(pos),
                      AUC=roc_auc_score(ref.y, ref.s), recall=float((pos.s > thr).mean()),
                      FPR_honest=float((g[g.y == 0].s > thr).mean())))
pd.DataFrame(cells).to_csv(os.path.join(out, 'per_cell_HGB.csv'), index=False)

# multiclass attack typing on the trace split (rows that are attacking)
lab = np.where(y_all == 1, V.attackType.astype(str).values, 'Benign')
tr, va, te = split('trace')
trs = subsample(tr, MAXNEG, MAXPOS)
m = HistGradientBoostingClassifier(max_iter=300, max_leaf_nodes=63, class_weight='balanced',
                                   random_state=7).fit(X_all[trs], lab[trs])
pl = m.predict(X_all[te])
from sklearn.metrics import confusion_matrix, classification_report
classes = ['Benign'] + ATTACKS
cm = confusion_matrix(lab[te], pl, labels=classes)
pd.DataFrame(cm, index=classes, columns=classes).to_csv(os.path.join(out, 'multiclass_confusion.csv'))
rep = classification_report(lab[te], pl, labels=classes, output_dict=True, zero_division=0)
pd.DataFrame(rep).T.to_csv(os.path.join(out, 'multiclass_report.csv'))
print('multiclass macro-F1', round(rep['macro avg']['f1-score'], 4))

# permutation importance of the trace-split HGB on a test sample
from sklearn.inspection import permutation_importance
tr, va, te = split('trace')
trs = subsample(tr, MAXNEG, MAXPOS)
hgb = HistGradientBoostingClassifier(max_iter=300, max_leaf_nodes=63, class_weight='balanced',
                                     random_state=7).fit(X_all[trs], y_all[trs])
tes = subsample(te, 60000 if not QUICK else 5000, 60000 if not QUICK else 5000)
pi = permutation_importance(hgb, X_all[tes], y_all[tes], scoring='roc_auc', n_repeats=5,
                            random_state=7, n_jobs=-1)
pd.DataFrame(dict(feature=FEATS, importance=pi.importances_mean, sd=pi.importances_std)) \
  .sort_values('importance', ascending=False).to_csv(os.path.join(out, 'importance_HGB.csv'), index=False)
print('done')
