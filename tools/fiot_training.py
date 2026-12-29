"""Compare fixed summary statistics on training data only."""
from fiot_replay import split, Path, hashlib, sys, PROJECT
sys.path.insert(0, str(PROJECT))
from satvuln import rf_rgb
from satvuln.rf_structure import structure
import numpy as np

train = split(Path(sys.argv[1]), "train")
files = {f.name.split("_")[0]: f for f in Path(sys.argv[2]).rglob("*_0.npy")}
names = sorted(train, key=lambda name: hashlib.sha256(("satvuln-fiot:" + name).encode()).digest())
groups = []
for i in names:
    a = np.load(files[i], allow_pickle=False)
    groups.append([rf_rgb.features(a), structure(a)])
labels = np.array([train[i] for i in names])
clean = np.where(labels == 0)[0]
fit, cal = clean[:-128], clean[-128:]
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import StratifiedKFold
def norms(x, floor, n):
    center = np.median(x[fit], axis=0)
    scale = np.maximum(floor, 1.4826*np.median(np.abs(x[fit]-center), axis=0))
    z = np.abs((x-center)/scale)
    score = z.max(axis=1) + np.partition(z, -n, axis=1)[:, -n:].mean(axis=1)
    return score / score[cal].max()
old, x = [np.stack(g) for g in zip(*groups)]
baseline = norms(old, 1., 32)
print("feature matrix", x.shape)
for group in [x[:,:24], x, x[:,24:-18], x[:,-18:]]:
    ratios = norms(group, 1e-6, 6)
    print("combined",group.shape[1], np.round(np.percentile(ratios[clean],[95,99,100]),2),
          [int(sum((ratios>1.15)&(baseline<=1)&(labels==i))) for i in range(9)])
indices = np.concatenate([fit, np.where(labels!=0)[0]])
for group in [x, x[:,:24]]:
    vals = np.zeros(len(labels))
    targets = labels[indices]
    for tr, va in StratifiedKFold(5,shuffle=True,random_state=7).split(group[indices],targets):
        train_ids = indices[tr]
        model = ExtraTreesClassifier(n_estimators=256,random_state=7,class_weight='balanced',n_jobs=2)
        model.fit(group[train_ids], labels[train_ids]!=0)
        vals[indices[va]] = model.predict_proba(group[indices[va]])[:,1]
    model.fit(group[indices],targets!=0)
    vals[cal] = model.predict_proba(group[cal])[:,1]
    print('ET',group.shape[1],'fit oof',np.round(np.percentile(vals[fit],[50,90,95,99,100]),3),
          'cal',np.round(np.percentile(vals[cal],[50,90,95,99,100]),3))
    print('important',np.argsort(-model.feature_importances_)[:15])
    for c in range(1,9):
        subset = vals[(labels==c)&(baseline<=1)]
        if len(subset):
            print("recovered",c,len(subset),[int(sum(subset>t)) for t in [vals[cal].max(),.8,.9,.95,.99]],
                  np.round(np.percentile(subset,[10,25,50,75]),3))
