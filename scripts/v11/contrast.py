"""Contrast (difference-in-differences) test used by gate G2c.

For one feature f, each vehicle-second in the attack window gives a within-pair
change d = x(attack run) - x(benign twin) at the same vehicle and second.
Attackers give the set D_att and honest vehicles of the same runs give D_hon.
The contrast AUC is

    C_f = max(U, 1 - U),  U = Pr[d_att > d_hon] + 0.5 Pr[d_att = d_hon],

the AUC of D_att against D_hon. A change that affects the whole run (as the
missing Data of v1.0.0 did) moves both sets alike and leaves C_f near 0.5; a
change that the attacker makes to its own traffic does not. Gate G2c takes the
largest C_f over features. Its null is computed the same way between two
benign runs of one trace, with the attackers of that trace as pseudo-attackers
(null_calibration.py).
"""
import numpy as np
from sklearn.metrics import roc_auc_score

KEYS = ['nodeId', 'timestamp']
SKIP = {'timestamp', 'nodeId', 'role', 'entryTime', 'timeSinceEntry', 'isAttackerNode', 'isAttack',
        'attackType', 'attackIntensity', 'attackersInRange', 'attackTypesInRange',
        'positionX', 'positionY', 'speed', 'acceleration', 'direction'}


def auc1(a, b):
    if len(a) < 20 or len(b) < 20:
        return np.nan
    x = np.r_[a, b]
    if np.all(x == x[0]):
        return 0.5
    u = roc_auc_score(np.r_[np.ones(len(a)), np.zeros(len(b))], x)
    return max(u, 1 - u)


def contrast(va, vb, att_ids, hon_ids, w0=60, w1=240, feats=None, max_hon=50000, seed=7):
    """Largest contrast AUC over features, and the sorted (auc, feature) list.

    va, vb: per-second node views of the two runs; att_ids, hon_ids: vehicle
    ids of (role-consistent) attackers and honest vehicles. Honest pairs are
    subsampled to max_hon for speed (fixed seed).
    """
    if feats is None:
        feats = [c for c in va.columns if c not in SKIP and c in vb.columns
                 and np.issubdtype(va[c].dtype, np.number)]
    a = va[va.timestamp.between(w0, w1 - 1)]
    b = vb[vb.timestamp.between(w0, w1 - 1)]
    J = a.merge(b[KEYS + feats], on=KEYS, suffixes=('', '_b'))
    JA = J[J.nodeId.isin(att_ids)]
    JH = J[J.nodeId.isin(hon_ids)]
    if len(JH) > max_hon:
        JH = JH.sample(max_hon, random_state=seed)
    out = []
    for f in feats:
        u = auc1((JA[f] - JA[f + '_b']).values, (JH[f] - JH[f + '_b']).values)
        if not np.isnan(u):
            out.append((u, f))
    out.sort(reverse=True)
    return (out[0] if out else (np.nan, '')), out, len(JA), len(JH)


def exposure(v, att_ids, r):
    """True for rows whose vehicle is within r of an attacker (other than itself)
    at that second, from recorded positions. Used in the same way for v1.0.0,
    v1.1 and the benign-replicate null, so exposure never depends on a label."""
    att = set(att_ids)
    out = np.zeros(len(v), dtype=bool)
    pos = v[['timestamp', 'nodeId', 'positionX', 'positionY']].reset_index(drop=True)
    for t, g in pos.groupby('timestamp', sort=False):
        isA = g.nodeId.isin(att).values
        if not isA.any():
            continue
        P = g[['positionX', 'positionY']].to_numpy(float)
        d2 = ((P[:, None, :] - P[None, isA, :]) ** 2).sum(-1)
        if isA.any():
            d2[isA, :] = np.where(d2[isA, :] == 0, np.inf, d2[isA, :])   # not exposed to itself
        out[g.index.values] = (d2 < r * r).any(1)
    return pd_series(out, v.index)


def pd_series(x, idx):
    import pandas as pd
    return pd.Series(x, index=idx)


def gate_g2(va, vb, att_ids, hon_ids, r, w0=60, w1=240, feats=None):
    """G2a: attackers vs unexposed honest vehicle-seconds; G2b: exposed vs
    unexposed honest vehicle-seconds. Exposure is taken in the first run (va)."""
    if feats is None:
        feats = [c for c in va.columns if c not in SKIP and c in vb.columns
                 and np.issubdtype(va[c].dtype, np.number)]
    a = va[va.timestamp.between(w0, w1 - 1)].copy()
    a['_exp'] = exposure(a, att_ids, r).values
    b = vb[vb.timestamp.between(w0, w1 - 1)]
    J = a.merge(b[KEYS + feats], on=KEYS, suffixes=('', '_b'))
    hon = J.nodeId.isin(hon_ids)
    JA, JE, JU = J[J.nodeId.isin(att_ids)], J[hon & J._exp], J[hon & ~J._exp]
    if len(JU) > 50000:
        JU = JU.sample(50000, random_state=7)
    if len(JE) > 50000:
        JE = JE.sample(50000, random_state=7)
    res = {}
    for name, X in (('a', JA), ('b', JE)):
        out = []
        for f in feats:
            u = auc1((X[f] - X[f + '_b']).values, (JU[f] - JU[f + '_b']).values)
            if not np.isnan(u):
                out.append((u, f))
        out.sort(reverse=True)
        res[name] = (out[0] if out else (np.nan, ''), out[:3], len(X))
    res['unexposed'] = len(JU)
    return res
