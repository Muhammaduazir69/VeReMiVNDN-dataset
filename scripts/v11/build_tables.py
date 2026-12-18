#!/usr/bin/env python3
"""
build_tables.py - consolidate a VeReMiVNDN v1.1 campaign into analysis tables.

  nodeview.parquet  every per-second row of every run (float32), with the run
                    factors (attack, density, ratio, seed) added as columns;
  nodes.parquet     the per-vehicle manifest of every run;
  runs.csv          one line per run (factors, vehicles, wall time, rows).

Usage: build_tables.py <campaign_dir> <out_dir>
"""
import glob, os, sys
import numpy as np, pandas as pd

src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
META_INT = ['timestamp', 'nodeId', 'isAttackerNode', 'isAttack', 'attackersInRange']
parts, nodes, runs = [], [], []
for d in sorted(glob.glob(os.path.join(src, '*'))):
    if not os.path.exists(os.path.join(d, '.done')):
        continue
    tag = os.path.basename(d)
    f = tag.split('_')
    if f[0] == 'Benign':
        attack, dens, ratio, seed = 'Benign', f[1], 0, int(f[2][1:])
    else:
        attack, dens, ratio, seed = f[0], f[1], int(f[2][1:]), int(f[3][1:])
    v = pd.read_csv(os.path.join(d, 'nodeview.csv.gz'))
    for c in v.columns:
        if v[c].dtype == np.float64:
            v[c] = v[c].astype(np.float32)
    for c in META_INT:
        v[c] = v[c].astype(np.int32)
    v['attackType'] = v['attackType'].fillna('').astype('category')
    v['attackTypesInRange'] = v['attackTypesInRange'].fillna('').astype('category')
    v['role'] = v['role'].astype('category')
    v.insert(0, 'run', tag)
    v.insert(1, 'scenario', attack)
    v.insert(2, 'density', dens)
    v.insert(3, 'ratio', np.int8(ratio))
    v.insert(4, 'seed', np.int8(seed))
    parts.append(v)
    n = pd.read_csv(os.path.join(d, 'nodes.csv'))
    n.insert(0, 'run', tag)
    nodes.append(n)
    ini = dict(l.strip().split('=', 1) for l in open(os.path.join(d, 'run.ini')) if '=' in l)
    runs.append(dict(run=tag, scenario=attack, density=dens, ratio=ratio, seed=seed,
                     vehicles=int(ini['vehicles']), wallSeconds=int(ini['wallSeconds']),
                     rows=len(v), attackerRows=int(v.isAttack.sum()),
                     attackers=int(n.isAttackerNode.sum())))
    print(tag, len(v), flush=True)
V = pd.concat(parts, ignore_index=True)
for c in ['run', 'scenario', 'density', 'attackType', 'attackTypesInRange', 'role']:
    V[c] = V[c].astype('category')
V.to_parquet(os.path.join(out, 'nodeview.parquet'), index=False)
pd.concat(nodes, ignore_index=True).to_parquet(os.path.join(out, 'nodes.parquet'), index=False)
pd.DataFrame(runs).to_csv(os.path.join(out, 'runs.csv'), index=False)
print('rows', len(V), 'runs', len(runs))
