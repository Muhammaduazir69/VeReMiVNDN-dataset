#!/usr/bin/env python3
"""
loss_check.py - Lemma 2 check: share of in-range frames lost at receivers
whose CBR was below 0.3, summed over the vehicles of each benign replicate.

Usage: loss_check.py <replicate_dir> <out_csv>
"""
import glob, gzip, os, sys
import pandas as pd

rows = []
for d in sorted(glob.glob(os.path.join(sys.argv[1], 'BenignRep_*'))):
    f = os.path.join(d, 'run.sca.gz')
    if not os.path.exists(f):
        continue
    tot = {'framesInRangeLowLoad': 0.0, 'framesLostLowLoad': 0.0}
    with gzip.open(f, 'rt') as fh:
        for line in fh:
            if line.startswith('scalar ') and 'vehicle[' in line:
                parts = line.split()
                if parts[2] in tot:
                    tot[parts[2]] += float(parts[3])
    parts = os.path.basename(d).split('_'); dens, seed = parts[1], parts[2]
    off = int(parts[3][1:]) if len(parts) > 3 else 100
    rows.append(dict(density=dens, seed=seed, offset=off, inRangeLowLoad=tot['framesInRangeLowLoad'],
                     lostLowLoad=tot['framesLostLowLoad'],
                     share=tot['framesLostLowLoad'] / max(1.0, tot['framesInRangeLowLoad'])))
    print(rows[-1])
pd.DataFrame(rows).to_csv(sys.argv[2], index=False)
