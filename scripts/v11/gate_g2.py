#!/usr/bin/env python3
"""
gate_g2.py - contrast form of gate G2, and the per-second check of gate G1.

For every attack run against the benign run of its trace (contrast.py):
  G2a  attackers' within-pair changes against those of honest vehicle-seconds
       with no attacker within range r. Content Poisoning and Selective
       Forwarding force a role on their attackers, so for them the twin is the
       role twin (same roles, no attack, datasets/v11_roletwins) when it
       exists; with the plain benign twin only attackers whose role is the
       same in both runs would be comparable.
  G2b  honest vehicle-seconds with an attacker within r against those without:
       the attack must change its neighbors, not only itself (requirement R3).
  G1p  largest position difference of one vehicle at one second between the
       two runs (the twin argument needs identical positions, not only entry).
Exposure is computed from recorded positions, so the same code runs on the
benign-replicate null (null_calibration.py) and on v1.0.0 (v100_gate.py).

Usage: gate_g2.py <campaign_dir> <out_csv> [workers] [roletwin_dir] [only_attacks,comma-separated]
"""
import glob, os, sys
from multiprocessing import Pool
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import gate_g2

camp, out = sys.argv[1:3]
NW = int(sys.argv[3]) if len(sys.argv) > 3 else 4
R = 800.0
RT = sys.argv[4] if len(sys.argv) > 4 else None
ONLY = sys.argv[5].split(',') if len(sys.argv) > 5 else None


def one(tag):
    att, dens, ratio, seed = tag.split('_')
    bdir = os.path.join(camp, 'Benign_%s_%s' % (dens, seed))
    twin = 'benign'
    if RT:
        rt = os.path.join(RT, '%sRoleTwin_%s_%s_%s' % (att, dens, ratio, seed))
        if os.path.exists(os.path.join(rt, '.done')):
            bdir, twin = rt, 'role'
    va = pd.read_csv(os.path.join(camp, tag, 'nodeview.csv.gz'), low_memory=False)
    vb = pd.read_csv(os.path.join(bdir, 'nodeview.csv.gz'), low_memory=False)
    na = pd.read_csv(os.path.join(camp, tag, 'nodes.csv'))
    nb = pd.read_csv(os.path.join(bdir, 'nodes.csv'))
    m = na.merge(nb[['nodeId', 'role']], on='nodeId', suffixes=('', '_b'))
    att_all = m.loc[m.isAttackerNode == 1, 'nodeId']
    att_rc = m.loc[(m.isAttackerNode == 1) & (m.role == m.role_b), 'nodeId']
    hon = m.loc[m.isAttackerNode == 0, 'nodeId']
    # exposure to any attacker (all act); G2a over role-consistent attackers
    ra = gate_g2(va, vb, att_rc, hon, R)
    rb = gate_g2(va, vb, att_all, hon, R)
    P = va[['nodeId', 'timestamp', 'positionX', 'positionY']].merge(
        vb[['nodeId', 'timestamp', 'positionX', 'positionY']], on=['nodeId', 'timestamp'])
    dpos = np.hypot(P.positionX_x - P.positionX_y, P.positionY_x - P.positionY_y)
    rec = dict(run=tag, twin=twin, attack=att, density=dens, ratio=int(ratio[1:]), seed=seed[1:],
               attackersAll=len(att_all), attackersRoleConsistent=len(att_rc),
               G2a_AUC=round(ra['a'][0][0], 4), G2a_feature=ra['a'][0][1], G2a_rows=ra['a'][2],
               G2a_top3=';'.join('%s=%.3f' % (f, u) for u, f in ra['a'][1]),
               G2b_AUC=round(rb['b'][0][0], 4), G2b_feature=rb['b'][0][1], G2b_rows=rb['b'][2],
               G2b_top3=';'.join('%s=%.3f' % (f, u) for u, f in rb['b'][1]),
               unexposedRows=rb['unexposed'],
               G1p_maxPosDiff_m=round(float(dpos.max()), 3), G1p_meanPosDiff_m=round(float(dpos.mean()), 4))
    print(rec['run'], rec['G2a_AUC'], rec['G2b_AUC'], rec['G1p_maxPosDiff_m'], flush=True)
    return rec


if __name__ == '__main__':
    tags = sorted(os.path.basename(p) for p in glob.glob(os.path.join(camp, '*'))
                  if os.path.exists(os.path.join(p, '.done')) and not os.path.basename(p).startswith('Benign'))
    if ONLY:
        tags = [t for t in tags if t.split('_')[0] in ONLY]
    with Pool(NW) as pool:
        rows = pool.map(one, tags, chunksize=1)
    pd.DataFrame(rows).to_csv(out, index=False)
