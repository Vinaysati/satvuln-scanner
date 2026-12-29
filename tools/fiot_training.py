"""Compare fixed summary statistics on training data only."""
from fiot_replay import split, Path, hashlib, sys, rf_rgb
from satvuln.rf_structure import structure
import numpy as np

train = split(Path(sys.argv[1]), "train")
files = {f.name.split("_")[0]: f for f in Path(sys.argv[2]).rglob("*_0.npy")}
names = sorted(train, key=lambda name: hashlib.sha256(("satvuln-fiot:" + name).encode()).digest())
groups = []
for i in names:
    a = np.load(files[i], allow_pickle=False)
    groups.append([rf_rgb.features(a), *structure(a)])
labels = np.array([train[i] for i in names])
clean = np.where(labels == 0)[0]
fit, cal = clean[:-128], clean[-128:]
ratios = []
for k, group in enumerate(zip(*groups)):
    x = np.stack(group)
    center = np.median(x[fit], axis=0)
    scale = np.maximum(1.0 if k == 0 else 1e-6, 1.4826*np.median(np.abs(x[fit]-center), axis=0))
    z = np.abs((x-center)/scale)
    n = 32 if k == 0 else min(6, len(center))
    score = z.max(axis=1) + np.partition(z, -n, axis=1)[:, -n:].mean(axis=1)
    limit = score[cal].max()
    print("scale", k, "limit", round(limit, 3), "clean percentiles", np.round(np.percentile(score[clean], [50,90,95,99,100]), 2))
    ratios.append(score / limit)
r = np.stack(ratios, axis=1)
for c in range(9):
    x = r[labels == c]
    remain = x[x[:,0] <= 1,1:]
    print("class", c, "total",len(x),"original misses",len(remain), "recoveries", (remain>1.15).sum(axis=0),
          "union",[(remain.max(axis=1)>t).sum().item() for t in [1,1.1,1.15,1.25,1.5]])
