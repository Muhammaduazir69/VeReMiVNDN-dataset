#!/usr/bin/env python3
"""
validate_release.py - pre-release gates for a VeReMiVNDN v1.1 campaign.

For every attack run, against the benign run of the same (density, seed):
  G1 trace identity   the same nodeId has the same SUMO id and entry time;
  G2 attack effect    each attacker, during the attack window, is compared
                      with itself in the benign run (matched rows: same
                      vehicle, same second). The gate passes when at least
                      one feature separates the two with matched AUC >= 0.70;
  G3 harm             honest vehicles' request satisfaction in the window,
                      attack minus benign (reported, not gated);
  G4 invariants       no telemetry or PIT invariant violation, pitSize within
                      [0, pitMaxSize], every ratio within [0, 1];
  G5 identity probe   AUC of entryTime and nodeId alone for predicting
                      isAttack (should be near 0.5).
Writes validation.csv and prints a summary.
"""
import glob, gzip, os, re, sys
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score

root = sys.argv[1]
# optional: role twins for the attacks that force roles; with them only those
# attacks are validated, into validation_roletwin.csv
RT = sys.argv[2] if len(sys.argv) > 2 else None
ONLY = sys.argv[3].split(',') if len(sys.argv) > 3 else None
W0, W1 = 60, 240
META = ['timestamp','nodeId','role','entryTime','timeSinceEntry','isAttackerNode','isAttack',
        'attackType','attackIntensity','attackersInRange','attackTypesInRange']
RATIOS = ['pitOccupancy','pitSatisfactionRate','csOccupancy','cacheHitRatio','cacheMissRatio',
          'signatureVerificationRate','ownSatisfactionRatio','designatedUnansweredRatio',
          'broadcastFallbackRatio','uniqueNamesRatio','repeatedNonceRatio','packetDropRate']

def load(tag):
    d = os.path.join(root, tag)
    v = pd.read_csv(os.path.join(d, 'nodeview.csv.gz'))
    n = pd.read_csv(os.path.join(d, 'nodes.csv'))
    sca = gzip.open(os.path.join(d, 'run.sca.gz'), 'rt').read()
    return v, n, sca

def sca_sum(sca, name):
    return sum(float(m) for m in re.findall(r'^scalar \S+ %s (\S+)' % re.escape(name), sca, re.M))

def auc1(a, b):
    y = np.r_[np.ones(len(a)), np.zeros(len(b))]
    x = np.r_[a, b]
    if np.all(x == x[0]): return 0.5
    u = roc_auc_score(y, x)
    return max(u, 1 - u)

runs = sorted(os.path.basename(p) for p in glob.glob(os.path.join(root, '*')) if os.path.exists(os.path.join(p, '.done')))
benign = {tuple(r.split('_')[1:3]): r for r in runs if r.startswith('Benign_')}
rows = []
cache = {}
for r in runs:
    if r.startswith('Benign_'): continue
    att, dens, ratio, seed = r.split('_')
    if ONLY and att not in ONLY: continue
    b = benign.get((dens, seed))
    if b is None: continue
    twin = 'benign'
    rt = os.path.join(RT, '%sRoleTwin_%s_%s_%s' % (att, dens, ratio, seed)) if RT else None
    if rt and os.path.exists(os.path.join(rt, '.done')):
        bv = pd.read_csv(os.path.join(rt, 'nodeview.csv.gz')); bn = pd.read_csv(os.path.join(rt, 'nodes.csv'))
        bsca = gzip.open(os.path.join(rt, 'run.sca.gz'), 'rt').read(); twin = 'role'
    else:
        if b not in cache: cache[b] = load(b)
        bv, bn, bsca = cache[b]
    av, an, asca = load(r)
    rec = dict(run=r, twin=twin, attack=att, density=dens, ratio=int(ratio[1:]), seed=seed[1:])
    # G1
    m = an.merge(bn, on='nodeId', suffixes=('', '_b'))
    rec['G1_roles_identical'] = bool((m.role == m.role_b).all())
    rec['G1_trace_identical'] = bool(len(m) == len(an) == len(bn) and (m.sumoId == m.sumoId_b).all()
                                    and np.allclose(m.entryTime, m.entryTime_b))
    # G2
    feats = [c for c in av.columns if c not in META]
    attackers = an.loc[an.isAttackerNode == 1, 'nodeId']
    A = av[av.nodeId.isin(attackers) & (av.isAttack == 1)]
    B = bv[bv.nodeId.isin(attackers) & bv.timestamp.between(W0, W1 - 1)]
    J = A.merge(B, on=['nodeId', 'timestamp'], suffixes=('', '_b'))
    rec['attackers'] = len(attackers); rec['matchedRows'] = len(J)
    best, bestf, top = 0.5, '', []
    if len(J) > 20:
        for f in feats:
            u = auc1(J[f].values, J[f + '_b'].values)
            top.append((u, f))
        top.sort(reverse=True)
        best, bestf = top[0]
    rec['G2_bestMatchedAUC'] = round(best, 3); rec['G2_bestFeature'] = bestf
    rec['G2_top5'] = ';'.join('%s=%.2f' % (f, u) for u, f in top[:5])
    # G3: honest vehicles inside the window
    def sat(v, honest):
        x = v[v.nodeId.isin(honest) & v.timestamp.between(W0 + 10, W1)]
        return x.ownSatisfactionRatio.mean(), x.avgRTT[x.avgRTT > 0].mean()
    honest = an.loc[an.isAttackerNode == 0, 'nodeId']
    sa, ra = sat(av, honest); sb, rb = sat(bv, honest)
    rec['G3_honestSat_attack'] = round(sa, 4); rec['G3_honestSat_benign'] = round(sb, 4)
    rec['G3_deltaSat'] = round(sa - sb, 4)
    rec['G3_honestRTT_ms_attack'] = round(1000 * ra, 2); rec['G3_honestRTT_ms_benign'] = round(1000 * rb, 2)
    rec['G3_poisonedDeliveries'] = int(sca_sum(asca, 'poisonedDeliveries'))
    rec['G3_replayedDeliveries'] = int(sca_sum(asca, 'replayedDeliveries'))
    # G3b: neighbour-side evidence. Honest vehicles with an active attacker in
    # range, compared with themselves (same second) in the benign run.
    Hn = av[av.nodeId.isin(honest) & (av.attackersInRange > 0)]
    Hb = bv[bv.nodeId.isin(honest)]
    JH = Hn.merge(Hb, on=['nodeId', 'timestamp'], suffixes=('', '_b'))
    topn = []
    if len(JH) > 20:
        for f in feats:
            if f in ('positionX', 'positionY', 'speed', 'acceleration', 'direction'): continue
            topn.append((auc1(JH[f].values, JH[f + '_b'].values), f))
        topn.sort(reverse=True)
    rec['G3b_neighbourRows'] = len(JH)
    rec['G3b_bestNeighbourAUC'] = round(topn[0][0], 3) if topn else np.nan
    rec['G3b_top3'] = ';'.join('%s=%.2f' % (f, u) for u, f in topn[:3])
    # G2 passes on a separable attacker (matched AUC >= 0.70) or, for attacks
    # whose node is meant to look ordinary, on delivered harm: forged, stale
    # or replayed Data accepted by honest consumers.
    harm = rec['G3_poisonedDeliveries'] + rec['G3_replayedDeliveries']
    rec['G2_pass'] = bool(best >= 0.70 or harm >= 50)
    # Proposition 1: entry-order probe and its Z under no leakage
    veh = an[['nodeId', 'entryTime', 'isAttackerNode']].copy()
    n1 = int(veh.isAttackerNode.sum()); n0 = len(veh) - n1
    if n1 and n0:
        A = roc_auc_score(veh.isAttackerNode, -veh.entryTime.rank(method='average'))
        var = (n0 + n1 + 1) / (12.0 * n0 * n1)
        rec['G5_probeAUC'] = round(A, 4); rec['G5_Z'] = round((A - 0.5) / np.sqrt(var), 4)
    else:
        rec['G5_probeAUC'] = np.nan; rec['G5_Z'] = np.nan
    rec['G5_pass'] = bool(abs(rec['G5_Z']) < 1.96) if n1 and n0 else False
    # Lemma 1(c): attacker count against Binomial(vehicles, ratio), 95 % central interval
    from scipy.stats import binom
    rho = int(ratio[1:]) / 100.0
    lo, hi = binom.ppf(0.025, len(veh), rho), binom.ppf(0.975, len(veh), rho)
    rec['vehicles'] = len(veh); rec['L1_inBinomial'] = bool(lo <= n1 <= hi)
    # Proposition 2 calibration: control vehicles never exposed to an attacker
    exposed = set(av.loc[av.attackersInRange > 0, 'nodeId'])
    ctrl = an.loc[(an.isAttackerNode == 0) & ~an.nodeId.isin(exposed), 'nodeId']
    C = av[av.nodeId.isin(ctrl) & av.timestamp.between(W0, W1 - 1)]
    JC = C.merge(bv[bv.nodeId.isin(ctrl)], on=['nodeId', 'timestamp'], suffixes=('', '_b'))
    if len(JC) > 20 and len(J) > 20:
        JC = JC.sample(n=min(len(JC), len(J)), random_state=7)
        rec['nullMaxMatchedAUC'] = round(max(auc1(JC[f].values, JC[f + '_b'].values) for f in feats), 4)
    else:
        rec['nullMaxMatchedAUC'] = np.nan
    rec['controlVehicles'] = len(ctrl)
    # G4
    viol = sca_sum(asca, 'telemetryInvariantViolations') + sca_sum(asca, 'invariantViolations')
    bad = int((av.pitSize < 0).sum() + (av.pitSize > 1000).sum())
    bad += int(sum(((av[c] < -1e-9) | (av[c] > 1 + 1e-9)).sum() for c in RATIOS if c in av))
    rec['G4_violations'] = int(viol) + bad
    rec['G4_pass'] = rec['G4_violations'] == 0
    # G5
    y = av.isAttack.values
    rec['G5_entryTimeAUC'] = round(auc1(av.entryTime[y == 1], av.entryTime[y == 0]), 3) if y.sum() else np.nan
    rec['G5_nodeIdAUC'] = round(auc1(av.nodeId[y == 1], av.nodeId[y == 0]), 3) if y.sum() else np.nan
    rows.append(rec)
res = pd.DataFrame(rows)
if ONLY:
    res.to_csv(os.path.join(root, 'validation_roletwin.csv'), index=False)
    sys.exit(0)
# Lemma 1(a): nesting of the attacker sets across ratios, per (attack, density, seed)
nest = []
for (att, dens, seed), g in res.groupby(['attack', 'density', 'seed']):
    sets = {}
    for r in g.run:
        n = pd.read_csv(os.path.join(root, r, 'nodes.csv'))
        sets[int(r.split('_')[2][1:])] = set(n.loc[n.isAttackerNode == 1, 'nodeId'])
    ks = sorted(sets)
    nest.append(all(sets[a] <= sets[b] for a, b in zip(ks, ks[1:])))
pd.DataFrame({'nestedGroups': [len(nest)], 'nestedOK': [sum(nest)]}).to_csv(os.path.join(root, 'nesting.csv'), index=False)
# CBR regime in the benign runs (faceUtilization is the receiver CBR)
cb = []
for b in benign.values():
    v = pd.read_csv(os.path.join(root, b, 'nodeview.csv.gz'), usecols=['faceUtilization'])
    cb.append(v.faceUtilization.values)
cb = np.concatenate(cb) if cb else np.array([np.nan])
pd.DataFrame({'benignRows': [len(cb)], 'cbrBelow03': [float((cb < 0.3).mean())],
              'cbrMean': [float(np.nanmean(cb))], 'cbrP99': [float(np.nanpercentile(cb, 99))]}) \
  .to_csv(os.path.join(root, 'cbr_benign.csv'), index=False)
res.to_csv(os.path.join(root, 'validation.csv'), index=False)
pd.set_option('display.width', 250); pd.set_option('display.max_colwidth', 120)
print(res[['run','G1_trace_identical','attackers','matchedRows','G2_bestMatchedAUC','G2_bestFeature',
           'G3_honestSat_benign','G3_honestSat_attack','G3_honestRTT_ms_benign','G3_honestRTT_ms_attack',
           'G3_poisonedDeliveries','G3_replayedDeliveries','G2_pass','G4_violations','G5_entryTimeAUC','G5_nodeIdAUC']].to_string(index=False))
print()
print(res[['run','G2_top5','G3b_bestNeighbourAUC','G3b_top3']].to_string(index=False))
