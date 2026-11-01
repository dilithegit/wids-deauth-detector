"""train_awid.py - train and test the deauth detector on the AWID3 window features.

Reads  data/awid_windows.csv   (made by build_awid_features.py)
Writes results/awid_metrics.json, results/awid_tree_rules.txt,
       results/awid_decision_tree.joblib, results/awid_confusion_matrix.png
"""
import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import TimeSeriesSplit
from sklearn.tree import DecisionTreeClassifier, export_text

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "awid_windows.csv"
RES = ROOT / "results"
RES.mkdir(exist_ok=True)

# No addresses, no times, and never attack_frames (that is the label in disguise).
FEATURES = ["frames", "deauth_count", "disassoc_count", "bcast_count", "unique_dest",
            "unique_reason", "reason_count", "protected_count", "mean_len",
            "deauth_share", "bcast_share", "reason_share", "protected_share"]

if not DATA.exists():
    raise SystemExit(f"Missing {DATA}. Run build_awid_features.py first.")

w = pd.read_csv(DATA).sort_values("window_start").reset_index(drop=True)
cut = int(len(w) * 0.7)
train, test = w.iloc[:cut], w.iloc[cut:]
X_tr, y_tr, X_te, y_te = train[FEATURES], train["label"], test[FEATURES], test["label"]

print(f"train: {len(train)} windows ({int(y_tr.sum())} attack) | test: {len(test)} windows ({int(y_te.sum())} attack)")
if y_te.sum() < 20:
    print("WARNING: fewer than 20 attack windows in the test set. Treat the scores as rough.")


def score(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"accuracy": round(accuracy_score(y, p), 4),
            "precision": round(precision_score(y, p, zero_division=0), 4),
            "recall": round(recall_score(y, p, zero_division=0), 4),
            "f1": round(f1_score(y, p, zero_division=0), 4),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}


tree = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=42).fit(X_tr, y_tr)
forest = RandomForestClassifier(n_estimators=200, max_depth=6, class_weight="balanced",
                                random_state=42).fit(X_tr, y_tr)

results = {
    "rule: any deauth frame": score(y_te, (X_te["deauth_count"] >= 1).astype(int)),
    "Decision Tree": score(y_te, tree.predict(X_te)),
    "Random Forest": score(y_te, forest.predict(X_te)),
}
results["_split"] = {"train_windows": len(train), "test_windows": len(test),
                     "train_attack": int(y_tr.sum()), "test_attack": int(y_te.sum())}

print("\nTest-set results")
for name, r in results.items():
    if name != "_split":
        print(f"{name:24s} acc {r['accuracy']:.4f} | prec {r['precision']:.4f} | rec {r['recall']:.4f} | "
              f"f1 {r['f1']:.4f} | TN {r['tn']} FP {r['fp']} FN {r['fn']} TP {r['tp']}")

rules = export_text(tree, feature_names=FEATURES)
print("\nDecision Tree rules:\n" + rules)
imp = pd.Series(tree.feature_importances_, index=FEATURES).sort_values(ascending=False)
print("Tree feature importance:\n" + imp[imp > 0].round(3).to_string())

# Stability check: train on the past, test on the next block, four times.
print("\nForward-in-time check (Decision Tree)")
for k, (a, b) in enumerate(TimeSeriesSplit(n_splits=4).split(w), 1):
    ya, yb = w.loc[a, "label"], w.loc[b, "label"]
    if ya.sum() == 0 or yb.sum() == 0:
        print(f"  fold {k}: skipped (no attack windows in train or test part)")
        continue
    m = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=42).fit(w.loc[a, FEATURES], ya)
    s = score(yb, m.predict(w.loc[b, FEATURES]))
    print(f"  fold {k}: test attack windows {int(yb.sum())} | precision {s['precision']:.3f} | recall {s['recall']:.3f}")

# Save the text results first, then the picture.
(RES / "awid_metrics.json").write_text(json.dumps(results, indent=2))
(RES / "awid_tree_rules.txt").write_text(rules)
joblib.dump({"model": tree, "features": FEATURES}, RES / "awid_decision_tree.joblib")

fig, ax = plt.subplots(figsize=(5, 4))
ConfusionMatrixDisplay.from_predictions(y_te, tree.predict(X_te), display_labels=["normal", "attack"],
                                        values_format="d", cmap="Blues", ax=ax)
ax.set_title("AWID3 Deauth: Decision Tree on the test set")
try:
    fig.savefig(RES / "awid_confusion_matrix.png", dpi=150, bbox_inches="tight")
    print("\nSaved results/awid_confusion_matrix.png")
except OSError:
    fig.savefig(RES / "awid_confusion_matrix_new.png", dpi=150, bbox_inches="tight")
    print("\nSaved results/awid_confusion_matrix_new.png (the first name was locked by another program)")
print("Saved results/awid_metrics.json, awid_tree_rules.txt, awid_decision_tree.joblib")