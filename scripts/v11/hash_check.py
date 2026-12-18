"""Assumption (A1) check: the v11 hash (V11Common.h, v11HashUniform) on
vehicle indices 0..19999 of each trace seed: uniformity (KS) of the attacker
and role draws, their correlation, and a chi-square test of attacker status
(ratio 0.2) against role. Usage: hash_check.py <out_csv>"""
import sys
import numpy as np, pandas as pd
from scipy import stats
M = (1 << 64) - 1


def h(i, s, c):
    z = ((i * 0x9E3779B97F4A7C15) & M) ^ ((((s + 0xBF58476D1CE4E5B9) & M) * 0x94D049BB133111EB) & M) \
        ^ ((c * 0xD6E8FEB86659FD93) & M)
    z ^= z >> 30; z = (z * 0xBF58476D1CE4E5B9) & M
    z ^= z >> 27; z = (z * 0x94D049BB133111EB) & M
    z ^= z >> 31
    return (z >> 11) / 9007199254740992.0


rows = []
for s in range(1, 6):
    a = np.array([h(i, s, 101) for i in range(20000)]); b = np.array([h(i, s, 202) for i in range(20000)])
    att = a < 0.2; role = np.digitize(b, [0.3, 0.7])
    tab = np.array([[np.sum(att & (role == k)), np.sum(~att & (role == k))] for k in range(3)])
    rows.append(dict(seed=s, ksAttackerP=stats.kstest(a, 'uniform').pvalue, ksRoleP=stats.kstest(b, 'uniform').pvalue,
                     corr=stats.pearsonr(a, b)[0], rankCorrIndex=stats.spearmanr(np.arange(20000), a)[0],
                     chi2RoleP=stats.chi2_contingency(tab)[1]))
pd.DataFrame(rows).to_csv(sys.argv[1], index=False); print(pd.DataFrame(rows).round(4))
