"""Channel load c_j in the benign runs, per density. Usage: load_dist.py <datasets/v11> <out.csv>"""
import glob, os, sys
import pandas as pd
rows = []
for d in ['low', 'med', 'high']:
    x = pd.concat([pd.read_csv(f, usecols=['faceUtilization']) for f in
                   glob.glob(os.path.join(sys.argv[1], f'Benign_{d}_s*', 'nodeview.csv.gz'))]).faceUtilization
    rows.append(dict(density=d, rows=len(x), below03=(x < 0.3).mean(), atLeast1=(x >= 1).mean(), median=x.median()))
pd.DataFrame(rows).to_csv(sys.argv[2], index=False); print(rows)
