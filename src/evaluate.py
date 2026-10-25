"""evaluate.py - Phase 5: evaluate the trained model on the held-out test set."""
import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")  # draw to a file, no pop-up window
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score,
                             classification_report, confusion_matrix,
                             precision_recall_fscore_support)

TRAIN = Path("data/train.csv")
TEST = Path("data/test.csv")
MODEL = Path("results/decision_tree.joblib")
RESULTS = Path("results")

bundle = joblib.load(MODEL)
model, FEATURES = bundle["model"], bundle["features"]

train = pd.read_csv(TRAIN)
test = pd.read_csv(TEST)

y_true = test["label"]
y_pred = model.predict(test[FEATURES])  # predictions on unseen test windows

accuracy = accuracy_score(y_true, y_pred)
precision, recall, f1, _ = precision_recall_fscore_support(
    y_true, y_pred, average="binary", pos_label=1, zero_division=0
)
tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
baseline = y_true.value_counts(normalize=True).max()
train_accuracy = accuracy_score(train["label"], model.predict(train[FEATURES]))

print("=== Held-out test results (attack = positive class) ===")
print(f"Test windows: {len(test)}  (normal {int((y_true == 0).sum())}, attack {int((y_true == 1).sum())})")
print(f"Accuracy:  {accuracy:.4f}   (always-normal baseline: {baseline:.4f})")
print(f"Precision: {precision:.4f}")
print(f"Recall:    {recall:.4f}")
print(f"F1-score:  {f1:.4f}")
print(f"Train accuracy {train_accuracy:.4f} vs test accuracy {accuracy:.4f}")

print("\nConfusion matrix counts:")
print(f"  True negatives  (normal, predicted normal): {tn}")
print(f"  False positives (normal, predicted attack): {fp}")
print(f"  False negatives (attack, predicted normal): {fn}")
print(f"  True positives  (attack, predicted attack): {tp}")

report = classification_report(y_true, y_pred, target_names=["normal", "attack"], zero_division=0)
print("\n" + report)

# --- Error analysis (diagnostic only; the headline numbers are above) ---
test = test.assign(predicted=y_pred)
missed = test[(test["label"] == 1) & (test["predicted"] == 0)]
multi = test[(test["label"] == 1) & (test["event_count"] >= 2)]
print("=== Error analysis ===")
print(f"Missed attack windows: {len(missed)}, of which single-event: {int((missed['event_count'] <= 1).sum())}")
if len(multi):
    print(f"Recall on attack windows with 2+ events (diagnostic): {(multi['predicted'] == 1).mean():.4f}")
false_alarms = test[(test["label"] == 0) & (test["predicted"] == 1)]
print(f"False alarms: {len(false_alarms)}")

# --- Save the results files FIRST, so a problem with the picture cannot lose them ---
RESULTS.mkdir(exist_ok=True)

metrics = {
    "test_windows": int(len(test)),
    "accuracy": float(accuracy), "precision": float(precision),
    "recall": float(recall), "f1": float(f1),
    "baseline_accuracy": float(baseline), "train_accuracy": float(train_accuracy),
    "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
}
(RESULTS / "metrics.json").write_text(json.dumps(metrics, indent=2))
(RESULTS / "classification_report.txt").write_text(report)
test[["mac_address", "window_start", "event_count", "disassoc_count",
      "label", "predicted"]].to_csv(RESULTS / "test_predictions.csv", index=False)

# --- Confusion matrix picture ---
fig, ax = plt.subplots(figsize=(5, 4))
ConfusionMatrixDisplay.from_predictions(
    y_true, y_pred, labels=[0, 1], display_labels=["Normal", "Attack"],
    cmap="Blues", ax=ax, values_format="d",   # "d" = whole numbers, no 4e+04
)
ax.set_title("Decision Tree - held-out test set")
plt.tight_layout()

image_path = RESULTS / "confusion_matrix.png"
try:
    fig.savefig(image_path, dpi=200)
except OSError:
    # Usually means the old picture is still open in an image viewer.
    image_path = RESULTS / "confusion_matrix_new.png"
    fig.savefig(image_path, dpi=200)
    print("\nWARNING: confusion_matrix.png is locked (close your image viewer).")

print(f"\nSaved: {image_path}, metrics.json, classification_report.txt, test_predictions.csv")