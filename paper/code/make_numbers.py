#!/usr/bin/env python3
"""
make_numbers.py - every number and generated table of the manuscript.

Reads the campaign outputs and writes generated/numbers.tex (one macro per
fact) and generated/tab_*.tex. Nothing in the text is typed by hand.

Usage: python3 code/make_numbers.py   (from Paper_v11/)
"""
import json, os
import numpy as np, pandas as pd
from scipy import stats

R = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
CAMP = os.environ.get('V11_CAMP', os.path.join(R, 'datasets', 'v11'))
TAB = os.environ.get('V11_TAB', os.path.join(R, 'datasets', 'v11_tables'))
BENCH = os.environ.get('V11_BENCH', os.path.join(R, 'results', 'v11_bench'))
AUDIT = os.environ.get('V11_AUDIT', os.path.join(R, 'results', 'v11_audit.csv'))
NULL = os.path.join(R, 'results', 'v11_null.csv')
LOSS = os.path.join(R, 'results', 'v11_loss.csv')
OUT = os.environ.get('V11_OUT', os.path.join(os.path.dirname(__file__), '..', 'generated'))
os.makedirs(OUT, exist_ok=True)

M = {}


def f3(x):
    return '%.3f' % x


def f2(x):
    return '%.2f' % x


def pct(x, d=1):
    return ('%.' + str(d) + 'f\\%%') % (100 * x)


NAMES = {'InterestFlooding': 'Interest Flooding', 'InterestAggregation': 'Interest Aggregation',
         'NamePrefixHijacking': 'Name Prefix Hijacking', 'RoutingInfoFlood': 'Routing Information Flood',
         'ContentPoisoning': 'Content Poisoning', 'SelectiveForwarding': 'Selective Forwarding',
         'ReplayAttack': 'Replay', 'CachePollution': 'Cache Pollution'}
ORDER = list(NAMES)
FEATNAME = {'pitSize': 'PIT size', 'pitOccupancy': 'PIT occupancy', 'designatedRxRate': 'designated-Interest rate',
            'annMinCost': 'min. announced cost', 'annTxRate': 'announcement rate', 'fibChurnRate': 'route churn',
            'unsignedDataRatio': 'unsigned Data', 'relayTxRate': 'relay rate', 'staleDataRatio': 'stale Data',
            'trafficEntropy': 'traffic entropy', 'pendingInterestDiversity': 'pending-name diversity',
            'avgInterestSize': 'Interest size', 'signatureVerificationRate': 'signature rate',
            'fibEvictionRate': 'route evictions', 'fibSize': 'FIB size', 'fibLearnedSize': 'learned routes',
            'pitAggregationRate': 'PIT aggregation', 'txDataRate': 'Data sent',
            'avgForwardingDelay': 'forwarding delay', 'cacheHitRatio': 'cache hit ratio'}

# ------------------------------------------------------------ campaign
val = pd.read_csv(os.path.join(CAMP, 'validation.csv'))
runs = pd.read_csv(os.path.join(TAB, 'runs.csv'))
nest = pd.read_csv(os.path.join(CAMP, 'nesting.csv'))
cbr = pd.read_csv(os.path.join(CAMP, 'cbr_benign.csv'))
M['NumRuns'] = str(len(runs))
M['NumAttackRuns'] = str(int((runs.scenario != 'Benign').sum()))
M['NumBenignRuns'] = str(int((runs.scenario == 'Benign').sum()))
M['NumRunsPerAttack'] = str(int((runs.scenario != 'Benign').sum() // 8))
M['NumRowsM'] = '%.1f' % (runs.rows.sum() / 1e6)
M['AttackRowsPct'] = pct(runs.attackerRows.sum() / runs.rows.sum(), 2)
M['CampaignHours'] = '%.0f' % (runs.wallSeconds.sum() / 3600 / 10)
M['NestedOK'] = '%d of %d groups' % (nest.nestedOK.iloc[0], nest.nestedGroups.iloc[0])
M['CBRBelowPct'] = pct(cbr.cbrBelow03.iloc[0])
nodes = pd.read_parquet(os.path.join(TAB, 'nodes.parquet'))
M['NumTracks'] = '{:,}'.format(len(nodes))
import glob
_hdr = pd.read_csv(sorted(glob.glob(os.path.join(CAMP, '*', 'nodeview.csv.gz')))[0], nrows=0).columns
_meta = {'timestamp', 'nodeId', 'role', 'entryTime', 'timeSinceEntry', 'isAttackerNode', 'isAttack',
         'attackType', 'attackIntensity', 'attackersInRange', 'attackTypesInRange'}
M['NumFeatures'] = str(len([c for c in _hdr if c not in _meta]))

# Lemma 1 and Proposition 1, over distinct attacker sets
u = val.drop_duplicates(['density', 'seed', 'ratio'])
M['BinomCoveragePct'] = pct(u.L1_inBinomial.mean())
z = u.G5_Z.dropna().values
M['ZMean'] = f2(z.mean()); M['ZSd'] = f2(z.std(ddof=1))
M['ZKSp'] = f2(stats.kstest(z, 'norm').pvalue)
M['NewAOnePassPct'] = pct((np.abs(z) < 1.96).mean())
M['NumAttackerSets'] = str(len(z))
# independent sets: the three ratios of one trace are nested, so test each ratio on its 15 traces
_pz = []
for rr, g in u.groupby('ratio'):
    zz = g.G5_Z.dropna().values
    _pz.append(stats.ttest_1samp(zz, 0.0).pvalue)
    M['ZMeanR%s' % {5: 'Five', 10: 'Ten', 20: 'Twenty'}[rr]] = f2(zz.mean())
M['ZRatioMinP'] = f2(min(_pz))

# G2 and G3 per attack
M['GTwoPassCount'] = str(int(val.G2_pass.sum()))
g = val.groupby('attack')
med = g.G2_bestMatchedAUC.median()
seven = med.drop('ReplayAttack')
M['GTwoMinSeven'] = f2(seven.min()); M['GTwoMaxSeven'] = f2(seven.max())
M['GTwoReplay'] = f2(med['ReplayAttack'])
M['ReplayDeliveries'] = '%.0f' % g.G3_replayedDeliveries.mean()['ReplayAttack']
_r = val[val.attack == 'ReplayAttack']
M['ReplayAUCPass'] = str(int((_r.G2_bestMatchedAUC >= 0.70).sum()))
M['ReplayRuns'] = str(len(_r))
M['ReplayDeliveriesMin'] = '%d' % _r.G3_replayedDeliveries.min()
M['BenignSat'] = f3(val.G3_honestSat_benign.mean())
M['BenignRTT'] = '%.1f' % val.G3_honestRTT_ms_benign.mean()
dsat = g.G3_deltaSat.mean()
M['WorstSatAttack'] = NAMES[dsat.idxmin()]
M['WorstSatDelta'] = '%.1f' % (-100 * dsat.min())
drtt = (g.G3_honestRTT_ms_attack.mean() - g.G3_honestRTT_ms_benign.mean())
M['WorstRTTAttack'] = NAMES[drtt.idxmax()]
nb = g.G3b_bestNeighbourAUC.median().sort_values(ascending=False)
M['NeighborMinSix'] = f2(nb.iloc[5])
# contrast gate G2 (gate_final.py)
PASS = 'G2_pass_contrast'
M['GTwoPassCount'] = str(int(val[PASS].sum()))
M['GTwoPassOriginal'] = str(int(val.G2_pass_original.sum()))
M['GTwoANPH'] = f3(val[val.attack == 'NamePrefixHijacking'].G2a_AUC.median())
_gh = val[val[PASS] & ~val.G2_pass_original]
M['GTwoGrayHoleOnly'] = str(len(_gh))
M['GrayHoleDropMinFail'] = '{:,}'.format(int(_gh.G3_grayHoleDropped.min())) if len(_gh) else '--'
M['GrayHoleDropMaxFail'] = '{:,}'.format(int(_gh.G3_grayHoleDropped.max())) if len(_gh) else '--'
M['GrayHoleSatNeg'] = str(int((_gh.G3_deltaSat < 0).sum()))
M['GrayHoleSatMin'] = '%.1f' % (-100 * _gh.G3_deltaSat.min()) if len(_gh) else '--'
M['GOnePosPass'] = str(int(val.G1p_pass.sum()))
M['GOnePosMax'] = '%.3g' % val.G1p_maxPosDiff_m.max()
ga, gb = g.G2a_AUC.median(), g.G2b_AUC.median()
M['GTwoAMin'] = f2(ga.min()); M['GTwoAMax'] = f2(ga.max()); M['GTwoAMinAttack'] = NAMES[ga.idxmin()]
M['GTwoBMin'] = f2(gb.min()); M['GTwoBMax'] = f2(gb.max()); M['GTwoBMinAttack'] = NAMES[gb.idxmin()]
both = (val.G2a_AUC >= val.tauA) & (val.G2b_AUC >= val.tauB)
M['GTwoHarmOnly'] = str(int((val[PASS] & ~both).sum()))
M['GTwoHarmOnlyReplay'] = str(int((val[PASS] & ~both & (val.attack == 'ReplayAttack')).sum()))
_w = {5: 'Five', 7: 'Seven', 9: 'Nine', 10: 'Ten', 11: 'Eleven', 12: 'Twelve'}
M['GTwoHarmOnlyReplayWord'] = _w.get(int(M['GTwoHarmOnlyReplay']), M['GTwoHarmOnlyReplay'])
M['GTwoBoth'] = str(int(both.sum()))
for a, short in (('ReplayAttack', 'Replay'), ('ContentPoisoning', 'CP'), ('SelectiveForwarding', 'SF')):
    x = val[val.attack == a]
    M['GTwoBoth' + short] = str(int(((x.G2a_AUC >= x.tauA) & (x.G2b_AUC >= x.tauB)).sum()))
    M['GTwoPass' + short] = str(int(x[PASS].sum()))
M['TauAMax'] = f2(val.tauA.max()); M['TauBMax'] = f2(val.tauB.max())
M['NullAMax'] = f2(val.nullG2aMax.max()); M['NullBMax'] = f2(val.nullG2bMax.max())
M['NullPairsPerCell'] = str(int(val.nullPairs.min()))
rc = val[val.attack.isin(['ContentPoisoning', 'SelectiveForwarding'])]
M['RoleConsistentPct'] = pct(rc.attackersRoleConsistent.sum() / rc.attackers.sum(), 0)
rob = pd.read_csv(os.path.join(R, 'results', 'v11_g2_robustness.csv')).groupby('threshold').passed.sum()
M['RobPassSixFive'] = str(int(rob[0.65])); M['RobPassSevenFive'] = str(int(rob[0.75])); M['RobPassEight'] = str(int(rob[0.80]))
# content poisoning: forged Data beyond the poisoner's range (cp_spread.py)
cps = pd.read_csv(os.path.join(R, 'results', 'v11_cp_spread.csv'))
M['CPSpreadUnexposedPct'] = pct(cps.unexposedShare.median(), 0)
M['CPSpreadUnexposedMin'] = pct(cps.unexposedShare.min(), 0)
M['CPSpreadExposedPct'] = pct(cps.exposedShare.median(), 0)
M['CPDeliveriesMin'] = '%d' % val[val.attack == 'ContentPoisoning'].G3_poisonedDeliveries.min()

# the same contrast gate on v1.0.0 (v100_g2.csv after gate_final.py)
o = pd.read_csv(os.path.join(R, 'results', 'v100_g2.csv'))
M['VOldRuns'] = str(len(o))
_tw = pd.read_csv(os.path.join(R, 'results', 'v100_twin.csv'))
M['VOldTwinOnlyPass'] = str(int((_tw.twinOnlyAUC >= 0.70).sum()))
M['VOldTwinHijack'] = f2(_tw[_tw.attack == 'NamePrefixHijacking'].twinOnlyAUC.median())
M['VOldTwinFlood'] = f2(_tw[_tw.attack == 'RoutingInfoFlood'].twinOnlyAUC.median())
# placebo test (K = 5): under no effect the real contrast beats all five with probability 1/6
M['VOldPlaceboPassB'] = str(int(o.placeboPassB.sum()))
M['VOldPlaceboPassBPct'] = pct(o.placeboPassB.mean(), 0)
M['VOldPlaceboBinomP'] = f2(stats.binomtest(int(o.placeboPassB.sum()), len(o), 1 / 6).pvalue)
M['VOldBarPassBoth'] = str(int(o.G2_pass_contrast.sum()))
_pl = val.dropna(subset=['placeboG2bMax']).groupby('attack').placeboPassB.agg(['sum', 'size'])
_pl['p'] = [stats.binomtest(int(a), int(n), 1 / 6, alternative='greater').pvalue for a, n in zip(_pl['sum'], _pl['size'])]
M['NewPlaceboPassBMinPct'] = pct((_pl['sum'] / _pl['size']).min(), 0)
M['NewPlaceboPassBMinAttack'] = NAMES[(_pl['sum'] / _pl['size']).idxmin()]
_pm = _pl.p.max()
M['NewPlaceboMaxP'] = (lambda e: '%s\\times10^{%d}' % (('%.0f' % (_pm / 10 ** e)), e))(int(np.floor(np.log10(_pm)))) if _pm < 0.001 else f3(_pm)
M['NewPlaceboAttacks'] = str(len(_pl))
M['VOldBMedian'] = f2(o.G2b_AUC.median())
M['VOldPlaceboBMed'] = f2(o.placeboG2bMax.median())
M['RoleTwinRuns'] = str(int((val.get('twin', pd.Series(dtype=str)) == 'role').sum()))

rows = []
for a in ORDER:
    x = val[val.attack == a]
    feat = x.G2a_feature.mode().iloc[0]
    rows.append('%s & %s & %s & %s & %s & %d/%d & %+.1f & %.1f & %.0f \\\\' % (
        NAMES[a], f2(x.G2_bestMatchedAUC.median()), f2(x.G2a_AUC.median()), FEATNAME.get(feat, feat),
        f2(x.G2b_AUC.median()), x[PASS].sum(), len(x),
        100 * x.G3_deltaSat.mean(), x.G3_honestRTT_ms_attack.mean(),
        (x.G3_poisonedDeliveries + x.G3_replayedDeliveries).mean()))
open(os.path.join(OUT, 'tab_gates.tex'), 'w').write(
    '\\setlength{\\tabcolsep}{2pt}\n'
    '\\begin{tabularx}{\\linewidth}{@{}>{\\raggedright\\arraybackslash}p{2.2cm}*{2}{>{\\centering\\arraybackslash}p{0.8cm}}'
    '>{\\raggedright\\arraybackslash}X>{\\centering\\arraybackslash}p{0.8cm}>{\\centering\\arraybackslash}p{0.9cm}'
    '>{\\centering\\arraybackslash}p{0.95cm}>{\\centering\\arraybackslash}p{0.85cm}>{\\centering\\arraybackslash}p{0.9cm}@{}}\n\\toprule\n'
    'Attack & Twin AUC & G2a & Attacker feature & G2b & G2 pass & $\\Delta$Sat. (pt) & RTT (ms) & Bad Data per run \\\\\n\\midrule\n'
    + '\n'.join(rows) + '\n\\bottomrule\n\\end{tabularx}\n')

M['ControlMatchedMedian'] = f2(val.nullMaxMatchedAUC.median())
# null calibration from benign replicates
if os.path.exists(NULL):
    nl = pd.read_csv(NULL)
    M['NullMatchedQNinetyFive'] = f2(nl.nullMaxMatchedAUC.quantile(0.95))
    M['NullMatchedMax'] = f2(nl.nullMaxMatchedAUC.max())
else:
    M['NullMatchedQNinetyFive'] = '\\textbf{??}'; M['NullMatchedMax'] = '\\textbf{??}'

# reception check
if os.path.exists(LOSS):
    lo_runs = pd.read_csv(LOSS)
    M['NumReplicates'] = str(len(lo_runs))
    lo = lo_runs.groupby(['density', 'seed'], as_index=False)[['inRangeLowLoad', 'lostLowLoad']].sum()
    share = lo.lostLowLoad.sum() / lo.inRangeLowLoad.sum()
    M['LossBenign'] = f3(share)
    M['LossDirection'] = 'close to the sender' if share < 0.204 else 'near the edge of the range'
    per = lo.lostLowLoad / lo.inRangeLowLoad
    M['LossMeasMin'] = f3(per.min()); M['LossMeasMax'] = f3(per.max())
    GEO = os.path.join(R, 'results', 'v11_geomloss.csv')
    if os.path.exists(GEO):
        ge = pd.read_csv(GEO)
        M['LossGeoMin'] = f3(ge.predLoss.min()); M['LossGeoMax'] = f3(ge.predLoss.max())
        M['LossCondMin'] = f3(ge.predLossLowLoadRx.min()); M['LossCondMax'] = f3(ge.predLossLowLoadRx.max())
        M['NearSharePct'] = f'{100 * ge.nearShare.mean():.0f}\\%'
        mg = ge.merge(lo.assign(meas=per), on=['density', 'seed'])
        M['LossGeoGap'] = f3((mg.meas - mg.predLoss).abs().max())
        M['LossCondGap'] = f3((mg.meas - mg.predLossLowLoadRx).abs().max())
else:
    M['LossBenign'] = '\\textbf{??}'; M['LossDirection'] = '\\textbf{??}'

# channel load per density (benign runs)
LOADF = os.path.join(R, 'results', 'v11_load.csv')
if os.path.exists(LOADF):
    ld = pd.read_csv(LOADF).set_index('density')
    for d, n in [('low', 'Low'), ('med', 'Med'), ('high', 'High')]:
        M[f'LoadBelow{n}'] = f"{100 * ld.loc[d, 'below03']:.1f}\\%"
        M[f'LoadMedian{n}'] = f"{ld.loc[d, 'median']:.2f}"
    M['LoadSatHigh'] = f"{100 * ld.loc['high', 'atLeast1']:.0f}\\%"

# routing flood mechanism on honest vehicles
RIFF = os.path.join(R, 'results', 'v11_rif.csv')
if os.path.exists(RIFF):
    rf = pd.read_csv(RIFF)
    M['RIFBcAttack'] = f2(rf.bcAttack.mean()); M['RIFBcBenign'] = f2(rf.bcBenign.mean())
    M['RIFFibAttack'] = f"{rf.fibAttack.mean():.0f}"; M['RIFFibBenign'] = f"{rf.fibBenign.mean():.0f}"
    rv = val[val.attack == 'RoutingInfoFlood']
    M['RIFSatUpRuns'] = str(int((rv.G3_deltaSat > 0).sum())); M['RIFRuns'] = str(len(rv))
    M['RIFSatDelta'] = f"{100 * rv.G3_deltaSat.mean():+.2f}"

# Assumption (A1): hash check
HF = os.path.join(R, 'results', 'v11_hash.csv')
if os.path.exists(HF):
    hc = pd.read_csv(HF)
    M['HashKSPass'] = str(int((hc.ksAttackerP > 0.05).sum() + (hc.ksRoleP > 0.05).sum()))
    M['HashCorrMax'] = '%.3f' % hc['corr'].abs().max()
    M['HashChiMinP'] = f2(hc.chi2RoleP.min())

# ------------------------------------------------------------ audit
au = pd.read_csv(AUDIT)


def A(version, check):
    r = au[(au.version == version) & (au.check == check)]
    return r.value.iloc[0]


for tag, ver in (('Old', 'v1.0.0'), ('New', 'v1.1')):
    M[tag + 'AOne'] = f2(A(ver, 'A1 attacker selection: AUC of entry order'))
    M[tag + 'ATwo'] = f2(A(ver, 'A2 identity-only detector AUC (seeds 4-5)'))
    for key, chk in (('AOne', 'A1 attacker selection: AUC of entry order'), ('ATwo', 'A2 identity-only detector AUC (seeds 4-5)')):
        r = au[(au.version == ver) & (au.check == chk)]
        lo = r['lo'].iloc[0] if 'lo' in r else np.nan; hi = r['hi'].iloc[0] if 'hi' in r else np.nan
        M[tag + key + 'CI'] = '[%s, %s]' % (f2(lo), f2(hi)) if np.isfinite(lo) else ''
    M[tag + 'AFour'] = '{:,}'.format(int(A(ver, 'A4 rows with pitSize > 1e6')))
    M[tag + 'AFive'] = pct(A(ver, 'A5 share of rows receiving Data: attack runs'))
    M[tag + 'AFiveBenign'] = pct(A(ver, 'A5 share of rows receiving Data: benign runs'))
    for key, att in (('Hijack', 'NamePrefixHijacking'), ('Flood', 'RoutingInfoFlood'), ('IF', 'InterestFlooding')):
        M[tag + 'Matched' + key + 'NC'] = f2(A(ver, 'A3 matched AUC, no cumulative features: ' + att))
        M[tag + 'Control' + key] = f2(A(ver, 'A3 control matched AUC, same feature: ' + att))
M['OldZMedian'] = '%.1f' % A('v1.0.0', 'A1 probe Z median')
M['OldAOnePassPct'] = pct(A('v1.0.0', 'A1 probe pass rate |Z|<1.96'))
M['NewControlSF'] = f2(A('v1.1', 'A3 control matched AUC, same feature: SelectiveForwarding'))
M['NewControlCP'] = f2(A('v1.1', 'A3 control matched AUC, same feature: ContentPoisoning'))
M['OldAttackRows'] = '{:,}'.format(int(A('v1.0.0', 'A5 attack rows')))

# ------------------------------------------------------------ benchmark
b = pd.read_csv(os.path.join(BENCH, 'benchmark.csv'))
M['NumBenchFeatures'] = str(len(json.load(open(os.path.join(BENCH, 'features.json')))))


def B(split, model, held=np.nan):
    x = b[(b.split == split) & (b.model == model)]
    if isinstance(held, str):
        x = x[x.held == held]
    return x.iloc[0]


tr = b[(b.split == 'trace') & (b.model != 'HGB-identity')]
best = tr.loc[tr.AUC.idxmax()]
LABEL = {'Rule-Satisfaction': 'Satisfaction~\\cite{afanasyev2013ifa}', 'Rule-Poseidon': 'Poseidon~\\cite{compagno2013poseidon}',
         'Magsi-DT': 'Magsi-DT~\\cite{magsi2023ifa}', 'Magsi-KNN': 'Magsi-KNN~\\cite{magsi2023ifa}',
         'Magsi-RF': 'Magsi-RF~\\cite{magsi2023ifa}', 'IForest': 'IForest~\\cite{liu2008iforest}',
         'LR': 'LR', 'RF': 'RF~\\cite{breiman2001rf}', 'HGB': 'HGB~\\cite{friedman2001gbm}', 'MLP': 'MLP',
         'GRU': 'GRU~\\cite{cho2014gru}'}
PLAIN = {'HGB': 'Gradient boosting', 'RF': 'The random forest', 'GRU': 'The GRU', 'MLP': 'The perceptron',
         'LR': 'Logistic regression'}
M['BestTraceModel'] = PLAIN.get(best.model, best.model)
M['BestTraceAUC'] = f3(best.AUC); M['BestTraceLo'] = f3(best.AUC_lo); M['BestTraceHi'] = f3(best.AUC_hi)
M['BestTraceMatched'] = f3(best.matchedAUC)
M['HGBTraceAUC'] = f3(B('trace', 'HGB').AUC)
M['SatTraceAUC'] = f3(B('trace', 'Rule-Satisfaction').AUC)
M['PoseidonTraceAUC'] = f3(B('trace', 'Rule-Poseidon').AUC)
M['MagsiTraceAUC'] = f3(B('trace', 'Magsi-RF').AUC)
M['MagsiRandomAUC'] = f3(B('random', 'Magsi-RF').AUC)
M['IForestTraceAUC'] = f3(B('trace', 'IForest').AUC)
M['GRUTraceAUC'] = f3(B('trace', 'GRU').AUC)
M['RandomHGBAUC'] = f3(B('random', 'HGB').AUC)
M['DensityHGBAUC'] = f3(B('density', 'HGB').AUC)
M['IdentityAUC'] = f3(B('trace', 'HGB-identity').AUC)
M['IdentityMatched'] = f3(B('trace', 'HGB-identity').matchedAUC)

# secondary statistics from the saved scores (analyze_preds.py)
AN = os.path.join(BENCH, 'analysis.csv')
if os.path.exists(AN):
    an = pd.read_csv(AN).set_index('what')
    def ci3(w):
        r = an.loc[w]; return f3(r.value), '[%s, %s]' % (f3(r.lo), f3(r.hi))
    for w, k in (('GRU - HGB', 'DiffGRUHGB'), ('MLP - HGB', 'DiffMLPHGB'), ('HGB - RF', 'DiffHGBRF'),
                 ('HGB - Magsi-RF', 'DiffHGBMagsi'), ('Magsi-RF - Magsi-KNN', 'DiffMagsiRFKNN')):
        M[k], M[k + 'CI'] = ci3(w)
    M['FPRExposed'] = f3(an.loc['HGB exposed'].value)
    M['FPRUnexposed'] = f3(an.loc['HGB unexposed_attackrun'].value)
    M['FPRBenign'] = f3(an.loc['HGB benign_run'].value)
    M['FPRIForestExposed'] = f3(an.loc['IForest exposed'].value)
    M['FPRIForestUnexposed'] = f3(an.loc['IForest unexposed_attackrun'].value)
    for mdl, k in (('Rule-Satisfaction', 'Sat'), ('Rule-Poseidon', 'Poseidon'), ('HGB', 'HGB')):
        M['Rule' + k + 'IF'] = f3(an.loc['%s on InterestFlooding' % mdl].value)
        M['Rule' + k + 'IA'] = f3(an.loc['%s on InterestAggregation' % mdl].value)
    M['RoleOnlyCP'] = f3(an.loc['role-only probe, ContentPoisoning'].value)
    M['RoleOnlySF'] = f3(an.loc['role-only probe, SelectiveForwarding'].value)
    M['WithinRoleCP'] = f3(an.loc['HGB, ContentPoisoning, producer rows only'].value)
    M['WithinRoleSF'] = f3(an.loc['HGB, SelectiveForwarding, forwarder rows only'].value)
    M['AllRowsCP'] = f3(an.loc['HGB, ContentPoisoning, all rows'].value)
    M['AllRowsSF'] = f3(an.loc['HGB, SelectiveForwarding, all rows'].value)
    M['GuardAUC'] = f3(an.loc['HGB trace, without 10 s after each window edge'].value)

# effect of the split on a fixed test pool (split_effect.py)
SE = os.path.join(R, 'results', 'v11_split_effect.csv')
if os.path.exists(SE):
    se = pd.read_csv(SE)
    for mdl, k in (('HGB', 'HGB'), ('Magsi-RF', 'Magsi')):
        for tr, kk in (('trace', 'Trace'), ('vehicle', 'Vehicle'), ('row', 'Row'),
                       ('vehicle-trace', 'TraceShift'), ('row-vehicle', 'RowLeak'), ('row-trace', 'RowTotal')):
            r = se[(se.model == mdl) & (se.train == tr)].iloc[0]
            M['SE' + k + kk] = f3(r.AUC); M['SE' + k + kk + 'CI'] = '[%s, %s]' % (f3(r.lo), f3(r.hi))
    _m = se[se.model == 'Magsi-RF'].set_index('train').AUC
    M['SEMagsiRatio'] = 'five' if round(_m['row-vehicle'] / _m['vehicle-trace']) == 5 else str(int(round(_m['row-vehicle'] / _m['vehicle-trace'])))
M['IdentityLo'] = f3(B('trace', 'HGB-identity').AUC_lo); M['IdentityHi'] = f3(B('trace', 'HGB-identity').AUC_hi)
rows = []
for m in ['Rule-Satisfaction', 'Rule-Poseidon', 'Magsi-DT', 'Magsi-KNN', 'Magsi-RF', 'IForest', 'LR', 'RF', 'HGB', 'MLP', 'GRU']:
    x = B('trace', m)
    bold = (m == best.model)
    auc = '%s [%s, %s]' % (f3(x.AUC), f3(x.AUC_lo), f3(x.AUC_hi))
    if bold:
        auc = '\\textbf{%s}' % auc
    rows.append('%s & %s & %s & %s & %s & %s \\\\' % (LABEL[m], auc, f3(x.AP), f3(x.F1), f3(x.FPR), f3(x.matchedAUC)))
    if m == 'IForest':
        rows.append('\\midrule')
open(os.path.join(OUT, 'tab_bench.tex'), 'w').write(
    '\\begin{tabular}{@{}lccccc@{}}\n\\toprule\nDetector & AUC [95\\% CI] & AP & F1 & FPR & Matched \\\\\n\\midrule\n'
    + '\n'.join(rows) + '\n\\bottomrule\n\\end{tabular}\n')
rows = []
for m in ['Magsi-RF', 'RF', 'HGB']:
    t, d, r = B('trace', m), B('density', m), B('random', m)
    rows.append('%s & %s & %s & %s & %s & %s & %s \\\\' % (LABEL[m], f3(t.AUC), f3(t.F1), f3(d.AUC), f3(d.F1), f3(r.AUC), f3(r.F1)))
idn = B('trace', 'HGB-identity')
rows.append('\\midrule\nIdentity detector & %s & %s & -- & -- & -- & -- \\\\' % (f3(idn.AUC), f3(idn.F1)))
open(os.path.join(OUT, 'tab_splits.tex'), 'w').write(
    '\\setlength{\\tabcolsep}{4pt}\n\\begin{tabular}{@{}lcccccc@{}}\n\\toprule\n & \\multicolumn{2}{c}{Unseen traces} & \\multicolumn{2}{c}{Unseen density} & \\multicolumn{2}{c}{Random rows} \\\\\n'
    '\\cmidrule(lr){2-3}\\cmidrule(lr){4-5}\\cmidrule(lr){6-7}\nDetector & AUC & F1 & AUC & F1 & AUC & F1 \\\\\n\\midrule\n'
    + '\n'.join(rows) + '\n\\bottomrule\n\\end{tabular}\n')
lo = b[b.split == 'loao'].set_index('held')
worst = lo.AUC.idxmin()
M['LoaoMinAUC'] = f3(lo.AUC.min()); M['LoaoMinAttack'] = NAMES[worst]
M['LoaoMinLo'] = f3(lo.loc[worst].AUC_lo); M['LoaoMinHi'] = f3(lo.loc[worst].AUC_hi)
M['LoaoHighAUCCount'] = str(int((lo.AUC >= 0.79).sum()))
for a, k in (('NamePrefixHijacking', 'NPH'), ('SelectiveForwarding', 'SF'), ('InterestFlooding', 'IF'),
             ('ContentPoisoning', 'CP'), ('InterestAggregation', 'IA'), ('RoutingInfoFlood', 'RIF')):
    M['LoaoRecall' + k] = f3(lo.loc[a]['R_' + a]); M['LoaoAUC' + k] = f3(lo.loc[a].AUC)
rows = []
for a in ORDER:
    if a in lo.index:
        x = lo.loc[a]
        rows.append('%s & %s & [%s, %s] & %s \\\\' % (NAMES[a], f3(x.AUC), f3(x.AUC_lo), f3(x.AUC_hi), f3(x['R_' + a])))
open(os.path.join(OUT, 'tab_loao.tex'), 'w').write(
    '\\begin{tabular}{@{}lccc@{}}\n\\toprule\nHeld-out attack & AUC & 95\\% interval & Recall \\\\\n\\midrule\n'
    + '\n'.join(rows) + '\n\\bottomrule\n\\end{tabular}\n')
h = B('trace', 'HGB')
rec = {a: h['R_' + a] for a in ORDER if 'R_' + a in h and not pd.isna(h['R_' + a])}
mn, mx = min(rec, key=rec.get), max(rec, key=rec.get)
M['RecallMin'] = pct(rec[mn], 0); M['RecallMinAttack'] = NAMES[mn]
M['RecallMax'] = pct(rec[mx], 0); M['RecallMaxAttack'] = NAMES[mx]
mc = pd.read_csv(os.path.join(BENCH, 'multiclass_report.csv'), index_col=0)
M['MulticlassFOne'] = f3(mc.loc['macro avg', 'f1-score'])
cm = pd.read_csv(os.path.join(BENCH, 'multiclass_confusion.csv'), index_col=0)
cn = cm.div(cm.sum(1), axis=0)
_att = [c for c in cm.index if c != 'Benign']
M['MCReplayToBenignPct'] = pct(cn.loc['ReplayAttack', 'Benign'], 0)
_bt = cn.loc['Benign', _att].sort_values(ascending=False)
M['MCBenignToFirstPct'] = pct(_bt.iloc[0], 1); M['MCBenignToFirst'] = NAMES[_bt.index[0]].lower() if NAMES[_bt.index[0]] != 'Replay' else 'replay'
M['MCBenignToSecondPct'] = pct(_bt.iloc[1], 1); M['MCBenignToSecond'] = NAMES[_bt.index[1]].lower()
_aa = cn.loc[_att, _att].values.copy(); np.fill_diagonal(_aa, 0)
M['MCMaxAttackPairPct'] = pct(_aa.max(), 1)
M['MCBenignPerAttack'] = '%.0f' % (cm.loc['Benign'].sum() / cm.loc[_att].sum(1).mean())

with open(os.path.join(OUT, 'numbers.tex'), 'w') as f:
    f.write('% generated by code/make_numbers.py; do not edit\n')
    for k in sorted(M):
        f.write('\\newcommand{\\%s}{%s\\xspace}\n' % (k, M[k]))
print(len(M), 'macros')
for k in sorted(M):
    print(k, '=', M[k])
