#!/usr/bin/env python3
"""
audit_versions.py - the five checks of the independent evaluation, run on
VeReMiVNDN v1.0.0 and on v1.1 with one code path.

  A1 attacker selection   AUC of vehicle index (entry order) for "is an attacker"
  A2 identity detector    gradient boosting on (nodeId, time) only, trained on
                          seeds 1-3 and tested on 4-5; AUC for isAttack rows
  A3 matched vehicle      per attack, the attacker during its attack against
                          the same vehicle at the same seconds of the benign
                          run of the same trace: best single-feature AUC with
                          and without cumulative features
  A4 counter invariants   rows with pitSize above 10^6 (wrapped counters)
  A5 Data in attack runs  share of rows with Data received, attack vs benign

Usage: audit_versions.py <v100_ml_dir> <v11_tables_dir> <out_csv>
"""
import glob, os, sys
import numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

v100_dir, v11_dir, out_csv = sys.argv[1:4]
CUMULATIVE = ['longTermInterestRate', 'totalPackets', 'totalBytes', 'contentStoreDiversity']
SKIP = {'run', 'config', 'attack', 'density', 'vehicles', 'attacker_ratio_pct', 'seed', 'timestamp',
        'nodeId', 'attackType', 'isAttack', 'attackIntensity', 'severity', 'attackLayer', 'scenario',
        'ratio', 'role', 'entryTime', 'timeSinceEntry', 'isAttackerNode', 'attackersInRange',
        'attackTypesInRange', 'positionX', 'positionY', 'speed', 'acceleration', 'direction'}


def auc1(a, b):
    if len(a) < 20 or len(b) < 20:
        return np.nan
    y = np.r_[np.ones(len(a)), np.zeros(len(b))]
    x = np.r_[a, b]
    if np.all(x == x[0]):
        return 0.5
    u = roc_auc_score(y, x)
    return max(u, 1 - u)


def load_v100():
    parts = []
    for f in sorted(glob.glob(os.path.join(v100_dir, '*.csv.gz'))):
        d = pd.read_csv(f)
        d['timestamp'] = np.floor(d.timestamp).astype(int)
        parts.append(d)
    V = pd.concat(parts, ignore_index=True)
    V['scenario'] = np.where(V.config == 'BenignTraffic', 'Benign', V.attack)
    V['ratio'] = V.attacker_ratio_pct
    return V


def read_f32(path, filters=None):
    """Read a parquet table with float64 columns cast to float32 (halves memory)."""
    import pyarrow as pa, pyarrow.parquet as pq
    t = pq.read_table(path, filters=filters)
    t = t.cast(pa.schema([pa.field(f.name, pa.float32()) if pa.types.is_float64(f.type) else f
                          for f in t.schema]))
    return t.to_pandas(strings_to_categorical=True)


def load_v11():
    V = read_f32(os.path.join(v11_dir, 'nodeview.parquet'))
    return V


def cluster_ci(frame, y, s, B=300):
    """95 % CI of an AUC from a two-level bootstrap: (trace, density) cells,
    then runs within cells. frame carries run, density and seed per row."""
    rng = np.random.default_rng(5)
    run = pd.Categorical(frame.run.astype(str)).codes
    cell = pd.Categorical(frame.density.astype(str) + '_' + frame.seed.astype(str)).codes
    cells = np.unique(cell)
    runs_in = {c: np.unique(run[cell == c]) for c in cells}
    rows_of = pd.Series(np.arange(len(run))).groupby(run).apply(lambda g: g.values).to_dict()
    y = np.asarray(y); s = np.asarray(s); out = []
    for _ in range(B):
        idx = []
        for c in rng.choice(cells, len(cells)):
            for r in rng.choice(runs_in[c], len(runs_in[c])):
                idx.append(rows_of[r])
        idx = np.concatenate(idx)
        if 0 < y[idx].sum() < len(idx):
            out.append(roc_auc_score(y[idx], s[idx]))
    return float(np.percentile(out, 2.5)), float(np.percentile(out, 97.5))


ZROWS = []


def audit(name, V, benign_ratio=None):
    res = []
    feats = [c for c in V.columns if c not in SKIP and np.issubdtype(V[c].dtype, np.number)]
    ism = (V.scenario != 'Benign').values
    att = V.loc[ism, ['run', 'nodeId', 'isAttack', 'density', 'seed', 'ratio', 'timestamp', 'scenario',
                      'dataRate']]
    # A1
    # Labels exist only while the attack runs (60 s to 240 s): a designated attacker
    # that is present only outside the window has isAttack = 0 on every row. Both
    # probes therefore use only vehicles and rows inside the window.
    win = att[(att.timestamp >= 60) & (att.timestamp < 240)]
    node = win.groupby(['run', 'nodeId'], observed=True).isAttack.max().reset_index()
    # rank of vehicle index within its run, so runs of different size are comparable
    node['rank'] = node.groupby('run', observed=True).nodeId.rank(pct=True)
    a1 = roc_auc_score(node.isAttack, -node['rank'])
    lo1, hi1 = cluster_ci(node.merge(win[['run', 'density', 'seed']].drop_duplicates(), on='run'),
                          node.isAttack.values, -node['rank'].values)
    res.append(dict(version=name, check='A1 attacker selection: AUC of entry order', value=a1, lo=lo1, hi=hi1))
    # Proposition 1 per run: Z of the entry-order AUC; runs sharing an attacker
    # set (same density, trace and ratio) are counted once.
    zs = []
    for (d, sd, r), g in node.merge(win[['run', 'density', 'seed', 'ratio']].drop_duplicates(), on='run') \
            .groupby(['density', 'seed', 'ratio'], observed=True):
        g = g[g.run == g.run.iloc[0]]
        n1 = int(g.isAttack.sum()); n0 = len(g) - n1
        if n1 and n0:
            A = roc_auc_score(g.isAttack, -g['rank'])
            zs.append((A - 0.5) / np.sqrt((n0 + n1 + 1) / (12.0 * n0 * n1)))
    zs = np.array(zs)
    ZROWS.extend(dict(version=name, Z=z) for z in zs)
    res.append(dict(version=name, check='A1 probe Z median', value=float(np.median(zs)), pairs=len(zs)))
    res.append(dict(version=name, check='A1 probe pass rate |Z|<1.96', value=float((np.abs(zs) < 1.96).mean())))
    # A2
    tr = win[win.seed <= 3]
    te = win[win.seed >= 4]
    m = HistGradientBoostingClassifier(max_iter=200, random_state=7).fit(
        tr[['nodeId', 'timestamp']].values, tr.isAttack.values)
    s2 = m.predict_proba(te[['nodeId', 'timestamp']].values)[:, 1]
    a2 = roc_auc_score(te.isAttack.values, s2)
    lo2, hi2 = cluster_ci(te, te.isAttack.values, s2)
    res.append(dict(version=name, check='A2 identity-only detector AUC (seeds 4-5)', value=a2, lo=lo2, hi=hi2))
    # A3
    B = V[V.scenario == 'Benign']
    if benign_ratio is not None:
        B = B[B.run.astype(str).str.contains('_r%02d_' % benign_ratio)]
    keys = ['density', 'seed', 'nodeId', 'timestamp']
    B = B.drop_duplicates(keys)
    for a in sorted(att.scenario.unique()):
        A = V[ism & (V.scenario == a).values & (V.isAttack == 1).values]
        J = A.merge(B[keys + feats], on=keys, suffixes=('', '_b'))
        best_all = max(((auc1(J[f].values, J[f + '_b'].values), f) for f in feats), default=(np.nan, ''))
        nc = [f for f in feats if f not in CUMULATIVE]
        best_nc = max(((auc1(J[f].values, J[f + '_b'].values), f) for f in nc), default=(np.nan, ''))
        res.append(dict(version=name, check=f'A3 matched AUC, all features: {a}', value=best_all[0],
                        note=best_all[1], pairs=len(J)))
        res.append(dict(version=name, check=f'A3 matched AUC, no cumulative features: {a}',
                        value=best_nc[0], note=best_nc[1], pairs=len(J)))
        # Control: honest vehicles of the same attack runs, same seconds, on the same
        # feature. If they separate from their benign selves as well as the attacker
        # does, the separation belongs to the run, not to the attacker.
        f = best_nc[1]
        if f:
            inw = (V.timestamp >= 60).values & (V.timestamp < 240).values
            C = V.loc[ism & (V.scenario == a).values & inw, ['run', 'nodeId', 'isAttack'] + keys[:2] + ['timestamp', f]]
            badn = C.groupby(['run', 'nodeId'], observed=True).isAttack.transform('max') > 0
            C = C[~badn.values]
            JC = C.merge(B[keys + [f]], on=keys, suffixes=('', '_b'))
            res.append(dict(version=name, check=f'A3 control matched AUC, same feature: {a}',
                            value=auc1(JC[f].values, JC[f + '_b'].values), note=f, pairs=len(JC)))
            del C, JC
    # A4
    res.append(dict(version=name, check='A4 rows with pitSize > 1e6', value=int((V.pitSize > 1e6).sum()),
                    note=f'max {V.pitSize.max():.3g}'))
    # A5
    res.append(dict(version=name, check='A5 attack rows', value=int(len(att))))
    res.append(dict(version=name, check='A5 share of rows receiving Data: attack runs',
                    value=float((att.dataRate > 0).mean())))
    res.append(dict(version=name, check='A5 share of rows receiving Data: benign runs',
                    value=float((V[V.scenario == 'Benign'].dataRate > 0).mean())))
    for r in res:
        print(r, flush=True)
    return res


rows = []
rows += audit('v1.1', load_v11())
rows += audit('v1.0.0', load_v100(), benign_ratio=10)
pd.DataFrame(rows).to_csv(out_csv, index=False)
pd.DataFrame(ZROWS).to_csv(out_csv.replace('.csv', '_z.csv'), index=False)
