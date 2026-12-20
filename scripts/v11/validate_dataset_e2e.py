#!/usr/bin/env python3
"""End-to-end, read-only validation of the released VeReMiVNDN v1.1 tables.

Checks every row and column of tables/nodeview.parquet and tables/nodes.parquet
against the data dictionary, the configuration (simulations/configs/
veremivndn_v11.ini) and the parameter and attack tables of the article.
Writes CSV and Markdown reports to the output directory. Nothing in the
release folder is modified.

Usage: validate_dataset_e2e.py <stage_dir> <out_dir>
"""
import gzip, os, re, sys, json
import numpy as np, pandas as pd, pyarrow.parquet as pq

STAGE, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
M = (1 << 64) - 1
W0, W1 = 60.0, 240.0
META = ['run', 'scenario', 'density', 'ratio', 'seed', 'timestamp', 'nodeId', 'role', 'entryTime',
        'timeSinceEntry']
LABELS = ['isAttackerNode', 'isAttack', 'attackType', 'attackIntensity', 'attackersInRange',
          'attackTypesInRange']
CAP_EXPECTED = {'Benign': 0}

# Bounds from the data dictionary and the configuration.
UNIT = ['pitOccupancy', 'pitSatisfactionRate', 'csOccupancy', 'cacheHitRatio', 'cacheMissRatio',
        'signatureVerificationRate', 'signatureFailureRate', 'unsignedDataRatio', 'lowTrustPacketRatio',
        'uniqueNamesRatio', 'repeatedNonceRatio', 'locationExposureRisk', 'anonymityScore',
        'designatedUnansweredRatio', 'broadcastFallbackRatio', 'ownSatisfactionRatio',
        'ownInvalidDataRatio', 'staleDataRatio', 'packetDropRate', 'avgTrustScore', 'minTrustScore',
        'maxTrustScore']
NONNEG_EXEMPT = {'acceleration', 'trendSlope', 'periodicity', 'direction', 'positionX', 'positionY',
                 'annMinCost'}
UPPER = {'csSize': 1000, 'fibLearnedSize': 200, 'faceUtilization': 1.5, 'avgHopCount': 5,
         'trustVariance': 0.25}
COMPLEMENT = [('signatureVerificationRate', 'signatureFailureRate'),
              ('locationExposureRisk', 'anonymityScore')]


def h(i, s, c):
    i = np.asarray(i, dtype=np.uint64)
    with np.errstate(over='ignore'):
        z = (i * np.uint64(0x9E3779B97F4A7C15)) ^ \
            ((np.uint64((s + 0xBF58476D1CE4E5B9) & M) * np.uint64(0x94D049BB133111EB))) ^ \
            (np.uint64(c) * np.uint64(0xD6E8FEB86659FD93))
        z ^= z >> np.uint64(30); z *= np.uint64(0xBF58476D1CE4E5B9)
        z ^= z >> np.uint64(27); z *= np.uint64(0x94D049BB133111EB)
        z ^= z >> np.uint64(31)
    return (z >> np.uint64(11)).astype(np.float64) / 9007199254740992.0


report = []          # (check, scope, result, detail)
def rec(check, scope, ok, detail=''):
    report.append(dict(check=check, scope=scope, result='PASS' if ok else 'FAIL', detail=str(detail)))

# ---------------------------------------------------------------- nodes
runs = pd.read_csv(os.path.join(STAGE, 'tables', 'runs.csv'))
nodes = pq.read_table(os.path.join(STAGE, 'tables', 'nodes.parquet')).to_pandas()
rec('runs.csv rows', 'all', len(runs) == 375, len(runs))
cnt = runs.groupby('scenario').size()
rec('runs per scenario', 'all', bool((cnt.drop('Benign') == 45).all() and cnt['Benign'] == 15), cnt.to_dict())

nodes = nodes.merge(runs[['run', 'scenario', 'density', 'ratio', 'seed']], on='run', how='left')
nodes['ratio'] = nodes['ratio'] / 100.0   # runs.csv stores percent
rec('nodes.parquet joined to runs', 'all', nodes['scenario'].notna().all(), nodes['scenario'].isna().sum())
u101 = h(nodes['nodeId'].values, 0, 101)  # placeholder, recomputed per seed below
u101 = np.empty(len(nodes)); u202 = np.empty(len(nodes))
for s in sorted(nodes['seed'].unique()):
    m = (nodes['seed'] == s).values
    u101[m] = h(nodes.loc[m, 'nodeId'].values, int(s), 101)
    u202[m] = h(nodes.loc[m, 'nodeId'].values, int(s), 202)
nodes['u101'] = u101; nodes['u202'] = u202
expAtt = (nodes['scenario'] != 'Benign') & (nodes['u101'] < nodes['ratio'])
mis = (expAtt.astype(int) != nodes['isAttackerNode']).sum()
rec('attacker set = hash rule u101 < ratio', 'nodes', mis == 0, f'{mis} mismatches of {len(nodes)}')
role = np.where(nodes['u202'] < 0.3, 'producer', np.where(nodes['u202'] < 0.7, 'forwarder', 'consumer'))
role = pd.Series(role, index=nodes.index)
cp = (nodes['scenario'] == 'ContentPoisoning') & (nodes['isAttackerNode'] == 1)
sf = (nodes['scenario'] == 'SelectiveForwarding') & (nodes['isAttackerNode'] == 1)
role[cp] = 'producer'
# SF: attacker is forwarder unless hash says producer? config: isForwarder = att || fwd; producer = !att && prod
role[sf] = 'forwarder'
mis = (role != nodes['role']).sum()
rec('roles = hash rule (forced roles for CP and SF attackers)', 'nodes', mis == 0,
    f'{mis} mismatches; examples: ' + nodes.loc[role != nodes['role'], ['run', 'nodeId', 'role']].head(3).to_dict('records').__str__())
# nesting
att = nodes[nodes['isAttackerNode'] == 1]
nest_bad = 0
for (sc, d, s), g in att.groupby(['scenario', 'density', 'seed']):
    sets = {r: set(g.loc[g['ratio'] == r, 'nodeId']) for r in g['ratio'].unique()}
    # nesting only across ids present in both runs; the fleet is the same trace so ids coincide
    for a, b in [(0.05, 0.10), (0.10, 0.20)]:
        if a in sets and b in sets and not sets[a] <= sets[b]:
            nest_bad += 1
rec('nesting 5% in 10% in 20% per (attack, density, trace)', 'nodes', nest_bad == 0, nest_bad)
# attack window
aw = att.copy()
okw = (aw['attackStart'] == W0) & (aw['attackStop'] == W1)
late = aw['entryTime'] >= W1
rec('manifest attack window = configured [60, 240] for every attacker', 'nodes', okw.all(), (~okw).sum())
# attackType / intensity per scenario
INT = {'InterestFlooding': .8, 'InterestAggregation': .8, 'NamePrefixHijacking': .9, 'RoutingInfoFlood': .9,
       'ContentPoisoning': .7, 'SelectiveForwarding': 1.0, 'ReplayAttack': 1.0, 'CachePollution': .8}
bad = 0
for sc, g in att.groupby('scenario'):
    bad += int((g['attackType'] != sc).sum()) + int((np.abs(g['attackIntensity'] - INT[sc]) > 1e-6).sum())
rec('attackType and intensity of every attacker = configuration', 'nodes', bad == 0, bad)
hon = nodes[nodes['isAttackerNode'] == 0]
rec('honest vehicles carry no attack fields', 'nodes',
    bool(((hon['attackType'].isna() | (hon['attackType'] == 'None')) & (hon['attackStart'] < 0)).all()),
    int((~((hon['attackType'].isna() | (hon['attackType'] == 'None')) & (hon['attackStart'] < 0))).sum()))
rec('requestsSatisfied <= requestsIssued', 'nodes', bool((nodes['requestsSatisfied'] <= nodes['requestsIssued']).all()),
    int((nodes['requestsSatisfied'] > nodes['requestsIssued']).sum()))
rec('exitTime >= entryTime and <= 300', 'nodes',
    bool(((nodes['exitTime'] >= nodes['entryTime']) & (nodes['exitTime'] <= 300.0001)).all()), '')
nv = nodes.groupby('run').size()
mm = (nv.reindex(runs['run']).values != runs['vehicles'].values).sum()
rec('vehicles per run: nodes.parquet = runs.csv', 'runs', mm == 0, mm)
ac = att.groupby('run').size().reindex(runs['run']).fillna(0).values
mm = (ac != runs['attackers'].values).sum()
rec('attackers per run: nodes.parquet = runs.csv', 'runs', mm == 0, mm)
# role shares
rs = nodes[nodes['scenario'] == 'Benign']['role'].value_counts(normalize=True)
rec('benign role shares ~ 30/40/30', 'nodes', abs(rs['producer'] - .3) < .03 and abs(rs['forwarder'] - .4) < .03,
    rs.round(4).to_dict())
# steady fleet: vehicles present at t in [60,240]
fleet = []
for r, g in nodes.groupby('run'):
    ts = np.arange(30, 300, 10)
    alive = [((g['entryTime'] <= t) & (g['exitTime'] > t)).sum() for t in ts]
    fleet.append(dict(run=r, fmin=min(alive[3:]), fmax=max(alive[3:]), fmean=np.mean(alive[3:])))
fleet = pd.DataFrame(fleet).merge(runs[['run', 'scenario', 'density', 'ratio', 'seed']], on='run')
fs = fleet.groupby('density')[['fmin', 'fmax', 'fmean']].agg(['min', 'max']).round(1)
fs.to_csv(os.path.join(OUT, 'fleet_size.csv'))
# identical fleets across runs of one (density, seed)
ident_bad = 0
for (d, s), g in nodes.groupby(['density', 'seed']):
    base = g[g['scenario'] == 'Benign'][['nodeId', 'entryTime']].set_index('nodeId')['entryTime']
    for r, gr in g.groupby('run'):
        x = gr.set_index('nodeId')['entryTime']
        if not (len(x) == len(base) and (x.reindex(base.index) - base).abs().max() < 1e-6):
            ident_bad += 1
rec('every run of a (density, trace) has the same vehicles and entry times', 'runs', ident_bad == 0, ident_bad)

# ---------------------------------------------------------------- nodeview
pf = pq.ParquetFile(os.path.join(STAGE, 'tables', 'nodeview.parquet'))
names = pf.schema_arrow.names
FEAT = [c for c in names if c not in META + LABELS]
NUMF = FEAT
print('features', len(FEAT))
rec('feature columns = 80 (78 + 2 positions)', 'nodeview', len(FEAT) == 80, len(FEAT))
rec('label columns', 'nodeview', all(c in names for c in LABELS), LABELS)

stats = {c: dict(nan=0, inf=0, mn=np.inf, mx=-np.inf, neg=0, above=0, s=0.0, ss=0.0, n=0, nz=0) for c in FEAT}
rows_run = {}
keys = []
viol = dict(isAttack_not_attacker=0, isAttack_outside_window=0, attacker_in_window_not_attacking=0,
            benign_inRange=0, benign_attacker=0, ts_range=0, attackType_mismatch=0, complement=0,
            pit_gt_cap=0, inrange_types_mismatch=0, honest_isAttack=0, intensity_mismatch=0)
first_attack = []
grp_sum = []   # per (scenario, density, ratio, cls) sums of features in [60,240)
scen_mom = []  # per scenario moments for dead-feature check
nodes_key = nodes.set_index(['run', 'nodeId'])
for rg in range(pf.num_row_groups):
    t = pf.read_row_group(rg).to_pandas()
    print('row group', rg, len(t), flush=True)
    for r, n in t['run'].value_counts().items():
        rows_run[r] = rows_run.get(r, 0) + int(n)
    # key: run code * 1e9 + nodeId*1000 + timestamp
    rcode = t['run'].astype('category').cat.codes  # local codes; hash string instead
    k = pd.util.hash_pandas_object(t[['run', 'nodeId', 'timestamp']], index=False).values
    keys.append(k)
    viol['ts_range'] += int(((t['timestamp'] < 30) | (t['timestamp'] > 300)).sum())
    ia = t['isAttack'] == 1
    viol['isAttack_not_attacker'] += int((ia & (t['isAttackerNode'] != 1)).sum())
    viol['isAttack_outside_window'] += int((ia & ((t['timestamp'] < W0) | (t['timestamp'] >= W1))).sum())
    ben = t['scenario'] == 'Benign'
    viol['benign_inRange'] += int((ben & (t['attackersInRange'] != 0)).sum())
    viol['benign_attacker'] += int((ben & (t['isAttackerNode'] != 0)).sum())
    at_ = t['attackType'].astype(str); sc_ = t['scenario'].astype(str)
    viol['attackType_mismatch'] += int(((t['isAttack'] == 1) & (at_ != sc_)).sum() + ((t['isAttack'] == 0) & (at_ != 'Benign')).sum())
    viol['intensity_mismatch'] += int(((t['isAttack'] == 0) & (t['attackIntensity'] != 0)).sum())
    fa = t[t['isAttack'] == 1].groupby(['run', 'nodeId'])['timestamp'].min()
    first_attack.append(fa)
    # in range types string consistent with count
    nonzero = t['attackersInRange'] > 0
    tt = t['attackTypesInRange'].astype(str)
    viol['inrange_types_mismatch'] += int((nonzero & ~tt.str.contains('|'.join(INT.keys()))).sum())
    # attacker active in window but isAttack==0 (expected after its attackStart)
    m = t[(t['isAttackerNode'] == 1)][['run', 'nodeId', 'timestamp', 'isAttack']]
    if len(m):
        j = m.join(nodes_key[['attackStart', 'attackStop']], on=['run', 'nodeId'])
        should = (j['timestamp'] >= np.ceil(j['attackStart'])) & (j['timestamp'] < j['attackStop']) & (j['attackStart'] >= 0)
        # rows exactly at the start second may be partial; count strict interior mismatches
        interior = (j['timestamp'] >= np.ceil(j['attackStart']) + 1) & (j['timestamp'] < j['attackStop'] - 1)
        viol['attacker_in_window_not_attacking'] += int((interior & (j['isAttack'] == 0)).sum())
        viol['honest_isAttack'] += int(((~should) & (j['isAttack'] == 1) & ~((j['timestamp'] >= np.floor(j['attackStart'])) & (j['timestamp'] <= np.ceil(j['attackStop'])))).sum())
    for a, b in COMPLEMENT:
        s = t[a] + t[b]
        has = (t[a] > 0) | (t[b] > 0)
        viol['complement'] += int((has & ((s - 1).abs() > 1e-3)).sum())
    viol['pit_gt_cap'] += int((t['pitOccupancy'] > 1 + 1e-9).sum())
    for c in FEAT:
        x = t[c].to_numpy(dtype=np.float64)
        st = stats[c]
        st['nan'] += int(np.isnan(x).sum()); st['inf'] += int(np.isinf(x).sum())
        xf = x[np.isfinite(x)]
        if len(xf):
            st['mn'] = min(st['mn'], xf.min()); st['mx'] = max(st['mx'], xf.max())
            st['s'] += xf.sum(); st['ss'] += (xf * xf).sum(); st['n'] += len(xf); st['nz'] += int((xf != 0).sum())
        if c not in NONNEG_EXEMPT:
            st['neg'] += int((xf < -1e-12).sum())
        if c in UNIT:
            st['above'] += int((xf > 1 + 1e-9).sum())
        if c in UPPER:
            st['above'] += int((xf > UPPER[c] + 1e-9).sum())
    # group sums in the attack window
    w = t[(t['timestamp'] >= W0) & (t['timestamp'] < W1)].copy()
    w['cls'] = np.where(w['isAttack'] == 1, 'attacking',
                        np.where(w['isAttackerNode'] == 1, 'attacker_idle',
                                 np.where(w['attackersInRange'] > 0, 'exposed', 'unexposed')))
    gcols = ['scenario', 'density', 'ratio', 'cls']
    g = w.groupby(gcols)[FEAT].sum(); g['_n'] = w.groupby(gcols).size()
    grp_sum.append(g)
    sm = t.groupby('scenario')[FEAT].agg(['sum']); sm.columns = [c[0] for c in sm.columns]
    sq = (t[FEAT] ** 2).groupby(t['scenario']).sum()
    sm['_n'] = t.groupby('scenario').size()
    scen_mom.append((sm, sq))
    del t, w

FA = pd.concat(first_attack).groupby(level=[0, 1]).min().rename('firstAttack').reset_index()
J = att.merge(FA, on=['run', 'nodeId'], how='left')
early = J[(J['entryTime'] < W1 - 1) & (J['exitTime'] > W0 + 1)]   # attackers that are on the road inside the window
exp_ = np.maximum(W0, np.ceil(early['entryTime']))
dev = (early['firstAttack'] - exp_).abs()
rec('effective start: first isAttack row = max(60, ceil(entry)), 1 s tolerance', 'nodeview',
    bool((dev <= 1.0).all()), f'max dev {dev.max()}, missing {int(early["firstAttack"].isna().sum())}')
left_early = J[J['exitTime'] <= W0]
rec('attackers leaving before 60 s have no isAttack row', 'nodeview', bool(left_early['firstAttack'].isna().all()), int(len(left_early)))
rec('attackers entering at or after 240 s have no isAttack row', 'nodeview', bool(J.loc[J['entryTime'] >= W1, 'firstAttack'].isna().all()),
    int(J.loc[J['entryTime'] >= W1, 'firstAttack'].notna().sum()))
keys = np.concatenate(keys)
dups = len(keys) - len(np.unique(keys))
rec('unique (run, nodeId, timestamp)', 'nodeview', dups == 0, dups)
rec('rows in parquet', 'nodeview', len(keys) == pf.metadata.num_rows, len(keys))
rr = pd.Series(rows_run).reindex(runs['run'])
mm = int((rr.values != runs['rows'].values).sum())
rec('rows per run: parquet = runs.csv', 'runs', mm == 0, mm)
for k_, v_ in viol.items():
    rec(f'label/structure: {k_}', 'nodeview', v_ == 0, v_)

srows = []
for c in FEAT:
    st = stats[c]
    mean = st['s'] / max(st['n'], 1); var = st['ss'] / max(st['n'], 1) - mean ** 2
    srows.append(dict(feature=c, nan=st['nan'], inf=st['inf'], min=st['mn'], max=st['mx'], mean=mean,
                      std=np.sqrt(max(var, 0)), nonzeroShare=st['nz'] / max(st['n'], 1), negatives=st['neg'],
                      aboveBound=st['above']))
S = pd.DataFrame(srows); S.to_csv(os.path.join(OUT, 'feature_stats.csv'), index=False)
rec('no NaN or inf in any feature', 'nodeview', int(S['nan'].sum() + S['inf'].sum()) == 0,
    S.loc[(S['nan'] + S['inf']) > 0, 'feature'].tolist())
rec('no negative values in non-signed features', 'nodeview', int(S['negatives'].sum()) == 0,
    S.loc[S['negatives'] > 0, ['feature', 'negatives']].to_dict('records'))
rec('ratios within [0,1], caps respected', 'nodeview', int(S['aboveBound'].sum()) == 0,
    S.loc[S['aboveBound'] > 0, ['feature', 'aboveBound', 'max']].to_dict('records'))
dead = S[(S['std'] < 1e-12)]['feature'].tolist()
rare = S[(S['nonzeroShare'] < 1e-3)]['feature'].tolist()
rec('constant features over the whole release (documented: nackRate, lowTrustPacketRatio)', 'nodeview', set(dead) <= {'nackRate', 'lowTrustPacketRatio'}, dead)
rec('features nonzero in fewer than 0.1% of rows (informational)', 'nodeview', True, rare)

# per-scenario constant features
sm = sum(x[0] for x in scen_mom); sq = sum(x[1] for x in scen_mom)
n = sm['_n']; mean = sm[FEAT].div(n, axis=0); var = sq[FEAT].div(n, axis=0) - mean ** 2
const = {sc: [c for c in FEAT if var.loc[sc, c] < 1e-12] for sc in var.index}
pd.Series({k: ', '.join(v) for k, v in const.items()}).to_csv(os.path.join(OUT, 'constant_per_scenario.csv'))

G = sum(grp_sum[1:], grp_sum[0]) if len(grp_sum) > 1 else grp_sum[0]
G = G.groupby(level=[0, 1, 2, 3]).sum()
Gm = G[FEAT].div(G['_n'], axis=0); Gm['_n'] = G['_n']
Gm.to_csv(os.path.join(OUT, 'window_means_by_cell.csv'))

# per-attack signatures: see attack_signature.py (this file writes only window_means_by_cell.csv)

# ---------------------------------------------------------------- realized attack rates from scalars
pat = re.compile(r'^scalar VndnNetwork\.vehicle\[(\d+)\]\.attackModule (attackPacketsGenerated|attackPacketsDropped|attackPacketsModified|totalInterestsFlooded|totalPollutionRequests) (\S+)')
pat2 = re.compile(r'^scalar VndnNetwork\.vehicle\[(\d+)\]\.controller (annOriginated|poisonedDeliveries|replayedDeliveries|staleDeliveries|framesLostChannel|packetsSent) (\S+)')
rate_rows = []
for r in runs['run']:
    sc = runs.loc[runs['run'] == r, 'scenario'].iloc[0]
    if sc == 'Benign':
        continue
    vals = {}
    with gzip.open(os.path.join(STAGE, 'runs', r, 'run.sca.gz'), 'rt') as f:
        for line in f:
            m = pat.match(line) or pat2.match(line)
            if m:
                vals.setdefault(int(m.group(1)), {})[m.group(2)] = float(m.group(3))
    a = nodes[(nodes['run'] == r) & (nodes['isAttackerNode'] == 1)]
    for _, v in a.iterrows():
        if v['attackStart'] < 0:
            continue
        dur = min(v['attackStop'], v['exitTime']) - v['attackStart']
        if dur <= 5:
            continue
        d = vals.get(int(v['nodeId']), {})
        rate_rows.append(dict(run=r, scenario=sc, density=runs.loc[runs['run'] == r, 'density'].iloc[0],
                              ratio=runs.loc[runs['run'] == r, 'ratio'].iloc[0], nodeId=v['nodeId'], dur=dur,
                              genRate=(d.get('totalInterestsFlooded') if sc == 'InterestFlooding' else
                                       d.get('totalPollutionRequests') if sc == 'CachePollution' else
                                       d.get('attackPacketsGenerated', np.nan)) / dur,
                              dropRate=d.get('attackPacketsDropped', np.nan) / dur,
                              modRate=d.get('attackPacketsModified', np.nan) / dur,
                              annOrigRate=d.get('annOriginated', np.nan) / 300.0))
R = pd.DataFrame(rate_rows)
R.to_csv(os.path.join(OUT, 'attacker_rates.csv'), index=False)
Rs = R.groupby(['scenario', 'density'])[['genRate', 'dropRate', 'modRate']].median().round(3)
Rs.to_csv(os.path.join(OUT, 'attacker_rates_summary.csv'))
EXP = {'InterestFlooding': 30 * .8, 'InterestAggregation': 15 * .8, 'NamePrefixHijacking': 2.0,
       'RoutingInfoFlood': 40 * .9, 'CachePollution': 20 * .8}
for sc, e in EXP.items():
    med = R.loc[R['scenario'] == sc, 'genRate'].median()
    rec(f'realized attack rate, {sc} (expected {e}/s)', 'scalars', abs(med - e) / e < 0.05, round(float(med), 3))

pd.DataFrame(report).to_csv(os.path.join(OUT, 'checks.csv'), index=False)
with open(os.path.join(OUT, 'checks.md'), 'w') as f:
    f.write('| Check | Scope | Result | Detail |\n|---|---|---|---|\n')
    for r_ in report:
        f.write(f"| {r_['check']} | {r_['scope']} | {r_['result']} | {r_['detail'][:300]} |\n")
print(pd.DataFrame(report).to_string())
