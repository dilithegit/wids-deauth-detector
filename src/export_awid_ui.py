"""export_awid_ui.py - package the project's REAL outputs for the replay console.

Reads (made by the earlier steps):
    data/awid_windows.csv
    results/awid_noreason_decision_tree.joblib   (the model without the reason-code shortcut)
    results/awid_noreason_metrics.json           (its scores)
    results/awid_metrics.json                    (the run WITH the shortcut, kept for comparison)
Writes:
    ui/data.js   (loaded by ui/index.html)

It also checks that the page will behave exactly like the Python code:
  1. the test windows are the same ones train_awid.py used (same split, same counts as metrics),
  2. the exported tree gives the same predictions as scikit-learn,
  3. it prints the alert counts for the replay, so you can compare them with the page.
"""
import json
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "awid_windows.csv"
MODEL = ROOT / "results" / "awid_noreason_decision_tree.joblib"
M_FINAL = ROOT / "results" / "awid_noreason_metrics.json"
M_SHORT = ROOT / "results" / "awid_metrics.json"
OUT = ROOT / "ui" / "data.js"
COOLDOWN_S = 60   # same idea as detect.py: one alert per access point per minute
SPLIT = 0.7       # same as train_awid.py

for path in (DATA, MODEL, M_FINAL, M_SHORT):
    if not path.exists():
        raise SystemExit(f"Missing file: {path}\nRun build_awid_features.py, train_awid.py and train_awid_noreason.py first.")

bundle = joblib.load(MODEL)
model, FEATURES = bundle["model"], bundle["features"]
final = json.loads(M_FINAL.read_text())
short = json.loads(M_SHORT.read_text())

w = pd.read_csv(DATA).sort_values("window_start").reset_index(drop=True)
cut = int(len(w) * SPLIT)
test = w.iloc[cut:].reset_index(drop=True)

# ---- Check 1: same test windows as the training script used ----
split = final["_split"]
if len(test) != split["test_windows"] or int(test["label"].sum()) != split["test_attack"]:
    raise SystemExit("The test windows here do not match results/awid_noreason_metrics.json. "
                     "Re-run build_awid_features.py and train_awid_noreason.py, then try again.")
print(f"Check 1 passed: {len(test)} test windows, {int(test['label'].sum())} attack windows, same as the training run")

# ---- Export the Decision Tree ----
t = model.tree_
left, right = t.children_left.tolist(), t.children_right.tolist()
tree = {
    "left": left,
    "right": right,
    "feature": [FEATURES[f] if left[i] != -1 else None for i, f in enumerate(t.feature)],
    "threshold": [float(th) if left[i] != -1 else None for i, th in enumerate(t.threshold)],
    "cls": [int(model.classes_[int(np.argmax(v[0]))]) for v in t.value],
}

# ---- Check 2: walk the exported tree in Python and compare with scikit-learn ----
X = test[FEATURES].to_numpy(float)
col = {f: i for i, f in enumerate(FEATURES)}


def walk(row):
    i = 0
    while left[i] != -1:
        i = left[i] if row[col[tree["feature"][i]]] <= tree["threshold"][i] else right[i]
    return tree["cls"][i]


mine = np.array([walk(r) for r in X])
sk = model.predict(test[FEATURES])
mismatch = int((mine != sk).sum())
print(f"Check 2: exported tree vs scikit-learn on {len(test)} windows: {mismatch} differences")
if mismatch:
    print("WARNING: differences found. Do not use the page until this is 0.")
test["pred"] = sk

tp = int(((test["label"] == 1) & (test["pred"] == 1)).sum())
if tp != final["Decision Tree"]["tp"]:
    print(f"WARNING: true positives here ({tp}) differ from the metrics file ({final['Decision Tree']['tp']}).")

# ---- Replay counts (same cooldown idea as detect.py) ----
last, flagged, alerts, missed, false_alarms = {}, 0, 0, 0, 0
for b, ts, p, y in zip(test["bssid"], test["window_start"], test["pred"], test["label"]):
    if p == 1:
        flagged += 1
        prev = last.get(b)
        if prev is None or ts - prev > COOLDOWN_S:
            alerts += 1
            if y == 0:
                false_alarms += 1
        last[b] = ts
    elif y == 1:
        missed += 1
expected = {"flagged": flagged, "alerts": alerts, "suppressed": flagged - alerts,
            "missed": missed, "false_alarms": false_alarms}
print(f"Replay: {len(test)} windows | flagged {flagged} | alerts {alerts} | repeats held back {flagged - alerts} "
      f"| missed attack windows {missed} | false alarms {false_alarms}")

windows = [
    {"t": int(r.window_start), "b": str(r.bssid),
     "f": [round(float(getattr(r, f)), 4) for f in FEATURES],
     "l": int(r.label)}
    for r in test.itertuples()
]

data = {
    "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
    "sklearn": sklearn.__version__,
    "cooldownSeconds": COOLDOWN_S,
    "features": FEATURES,
    "tree": tree,
    "importances": {f: float(v) for f, v in zip(FEATURES, model.feature_importances_)},
    "metrics": {"final": final, "shortcut": short},
    "windows": windows,
    "expected": expected,
}

OUT.parent.mkdir(exist_ok=True)
OUT.write_text("window.WIDS = " + json.dumps(data, separators=(",", ":")) + ";\n", encoding="utf-8")
print(f"\nWrote {OUT} ({OUT.stat().st_size / 1024:.0f} KB). Now open ui\\index.html")
