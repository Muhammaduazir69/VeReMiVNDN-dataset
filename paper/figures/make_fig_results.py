#!/usr/bin/env python3
"""
make_fig_results.py - Fig. 2 (gates) and Fig. 3 (benchmark) from the campaign.

Fig. 2: (a) per-run identity-probe Z of v1.0.0 and v1.1 against N(0,1);
        (b) per-run margin of the two G2 contrasts over the within-run placebo, both versions.
Fig. 3: AUC with 95% cluster-bootstrap intervals per detector under the
        trace, density and random splits.
Usage: python3 figures/make_fig_results.py   (from Paper_v11/)
"""
import os
import numpy as np, pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from scipy import stats

R = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
OUT = os.environ.get('V11_FIGOUT', os.path.dirname(os.path.abspath(__file__)))
plt.rcParams.update({'font.family': 'sans-serif', 'font.sans-serif': ['Helvetica', 'Arial', 'DejaVu Sans'],
                     'font.size': 8, 'axes.linewidth': 0.6, 'xtick.major.width': 0.6, 'ytick.major.width': 0.6,
                     'pdf.fonttype': 42, 'axes.spines.top': False, 'axes.spines.right': False})
BLUE, RED, GRAY, GREEN = '#2f5f8f', '#c0392b', '#8a8f98', '#2f7d4f'
SHORT = {'InterestFlooding': 'IF', 'InterestAggregation': 'IA', 'NamePrefixHijacking': 'NPH',
         'RoutingInfoFlood': 'RIF', 'ContentPoisoning': 'CP', 'SelectiveForwarding': 'SF',
         'ReplayAttack': 'Replay', 'CachePollution': 'CPol'}

# ------------------------------------------------------------------ Fig. 2
val = pd.read_csv(os.environ.get('V11_VAL', os.path.join(R, 'datasets', 'v11', 'validation.csv')))
au = pd.read_csv(os.environ.get('V11_AUDITZ', os.path.join(R, 'results', 'v11_audit_z.csv')))       # version, Z (one per attacker set)
nullp = os.path.join(R, 'results', 'v11_null.csv')
fig, ax = plt.subplots(1, 2, figsize=(7.0, 2.7), gridspec_kw={'width_ratios': [1, 2.0]})
a = ax[0]
xs = np.linspace(-4, 12, 400)
a.plot(xs, stats.norm.pdf(xs), color=GRAY, lw=1.0, label='N(0,1), Prop. 1')
for ver, col, lab in (('v1.0.0', RED, 'v1.0.0'), ('v1.1', BLUE, 'v1.1')):
    if ver == 'v1.1':   # gate G5: designated attackers over all vehicles, the setting of Prop. 1
        z = val.drop_duplicates(['density', 'seed', 'ratio']).G5_Z.dropna().values
    else:               # v1.0.0 has no designated-attacker flag: audit probe on the attack window
        z = au.loc[au.version == ver, 'Z'].values
    a.hist(z, bins=np.arange(-4, 12.5, 0.5), density=True, color=col, alpha=0.55, label='%s (%d sets)' % (lab, len(z)),
           hatch='//' if ver == 'v1.0.0' else None, edgecolor=col, linewidth=0.4)
a.axvspan(-1.96, 1.96, color=GRAY, alpha=0.12, lw=0)
a.set_xlabel('entry-order probe $Z$ per attacker set'); a.set_ylabel('density')
a.set_ylim(0, 0.85); a.legend(frameon=False, fontsize=7, loc='upper right'); a.set_title('(a) entry-order probe, both versions', fontsize=8, loc='left')
b = ax[1]
# margin of each contrast over the largest of its five placebo values: above 0 beats the placebo
order = list(SHORT)
old = pd.read_csv(os.path.join(R, 'results', 'v100_g2.csv'))
groups = [(SHORT[k], val[val.attack == k], 'v1.1') for k in order] + \
         [(SHORT[k], old[old.attack == k], 'v1.0.0') for k in ['InterestFlooding', 'InterestAggregation', 'NamePrefixHijacking', 'RoutingInfoFlood']]
pos, da, db, cols = [], [], [], []
for g, (lab, x, ver) in enumerate(groups):
    c = g * 1.0 + (0.6 if ver == 'v1.0.0' else 0.0)
    pos.append(c); da.append((x.G2a_AUC - x.placeboG2aMax).dropna().values); db.append((x.G2b_AUC - x.placeboG2bMax).dropna().values)
    cols.append(BLUE if ver == 'v1.1' else RED)
for d, off, face, hatch in ((da, -0.18, '#dbe5f0', None), (db, 0.18, '#f6f1e3', '////')):
    bp = b.boxplot(d, positions=[p_ + off for p_ in pos], widths=0.3, patch_artist=True, showfliers=True,
                   flierprops={'markersize': 1.5, 'markeredgecolor': GRAY}, manage_ticks=False)
    for bx, col in zip(bp['boxes'], cols):
        bx.set_facecolor(face); bx.set_edgecolor(col); bx.set_linewidth(0.7); bx.set_hatch(hatch)
    for k_, m in enumerate(bp['medians']):
        m.set_color(cols[k_])
b.axhline(0, color=GRAY, ls=':', lw=0.9)
b.axvline((pos[7] + pos[8]) / 2, color=GRAY, lw=0.5)
b.text(pos[0] - 0.4, 0.48, 'v1.1', color=BLUE, fontsize=7, va='top')
b.text(pos[8] - 0.4, 0.48, 'v1.0.0', color=RED, fontsize=7, va='top')
from matplotlib.patches import Patch
b.legend(handles=[Patch(facecolor='#dbe5f0', edgecolor=GRAY, label='$C_{\\mathrm{a}}$: attackers vs. unexposed'),
                  Patch(facecolor='#f6f1e3', edgecolor=GRAY, hatch='////', label='$C_{\\mathrm{b}}$: exposed vs. unexposed')],
         frameon=False, fontsize=6.5, loc='lower left', ncol=2)
b.set_xticks(pos); b.set_xticklabels([g[0] for g in groups], rotation=25)
b.set_ylim(-0.4, 0.5); b.set_ylabel('contrast minus placebo max.')
b.set_title('(b) contrasts against the within-run placebo', fontsize=8, loc='left')
fig.tight_layout(w_pad=1.5)
fig.savefig(os.path.join(OUT, 'fig2_gates.pdf'), bbox_inches='tight'); fig.savefig(os.path.join(OUT, 'fig2_gates.png'), dpi=200, bbox_inches='tight')

# ------------------------------------------------------------------ Fig. 3
bb = pd.read_csv(os.environ.get('V11_BENCHCSV', os.path.join(R, 'results', 'v11_bench', 'benchmark.csv')))
models = ['Rule-Satisfaction', 'Rule-Poseidon', 'Magsi-DT', 'Magsi-KNN', 'Magsi-RF', 'IForest', 'LR', 'RF', 'HGB', 'MLP', 'GRU']
lab = ['Satisf.', 'Poseidon', 'Magsi-DT', 'Magsi-KNN', 'Magsi-RF', 'IForest', 'LR', 'RF', 'HGB', 'MLP', 'GRU']
fig, a = plt.subplots(figsize=(7.0, 2.4))
w = 0.26
for j, (sp, col, h, name) in enumerate((('trace', BLUE, None, 'unseen traces'), ('density', GREEN, '..', 'unseen density'),
                                        ('random', GRAY, '//', 'random rows (reference)'))):
    y, lo, hi = [], [], []
    for m in models:
        r = bb[(bb.split == sp) & (bb.model == m)]
        if len(r):
            r = r.iloc[0]; y.append(r.AUC); lo.append(r.AUC - r.get('AUC_lo', r.AUC)); hi.append(r.get('AUC_hi', r.AUC) - r.AUC)
        else:
            y.append(np.nan); lo.append(0); hi.append(0)
    x = np.arange(len(models)) + (j - 1) * w
    a.bar(x, y, w, color=col, alpha=0.85 if sp != 'random' else 0.45, hatch=h, edgecolor='white', linewidth=0.3, label=name)
    a.errorbar(x, y, yerr=[np.nan_to_num(lo), np.nan_to_num(hi)], fmt='none', ecolor='#333333', elinewidth=0.6, capsize=1.2)
a.axvline(5.5, color=GRAY, lw=0.5, ls=':')
a.text(2.5, 1.02, 'earlier detectors', ha='center', fontsize=7, color=GRAY)
a.text(8.0, 1.02, 'all features', ha='center', fontsize=7, color=GRAY)
a.set_xticks(range(len(models))); a.set_xticklabels(lab, rotation=25, ha='right')
a.set_ylim(0.4, 1.05); a.set_ylabel('AUC'); a.axhline(0.5, color=GRAY, lw=0.5)
a.legend(frameon=False, ncol=3, fontsize=7, loc='lower center', bbox_to_anchor=(0.5, 1.0))
fig.tight_layout()
fig.savefig(os.path.join(OUT, 'fig3_bench.pdf'), bbox_inches='tight'); fig.savefig(os.path.join(OUT, 'fig3_bench.png'), dpi=200, bbox_inches='tight')
print('figures written')
