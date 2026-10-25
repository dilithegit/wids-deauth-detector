"""train_model.py - Phase 4: chronological split and Decision Tree training."""
from pathlib import Path

import joblib
import pandas as pd
from sklearn.tree import DecisionTreeClassifier, export_text

WINDOWS = Path("data/windows.csv")
TRAIN_OUT = Path("data/train.csv")
TEST_OUT = Path("data/test.csv")
MODEL_OUT = Path("results/decision_tree.joblib")
TRAIN_FRACTION = 0.70

# The model's inputs. The label and device name are deliberately NOT in this list.
FEATURES = ["event_count", "events_per_second", "disassoc_count",
            "assoc_count", "disassoc_ratio", "burst_span_s"]
TARGET = "label"

df = pd.read_csv(WINDOWS, parse_dates=["window_start"])

# Split each class by time: earliest 70% -> train, latest 30% -> test.
train_parts, test_parts = [], []
for _, group in df.groupby(TARGET):
    group = group.sort_values("window_start")
    cut = int(len(group) * TRAIN_FRACTION)
    train_parts.append(group.iloc[:cut])
    test_parts.append(group.iloc[cut:])

train = pd.concat(train_parts).sort_values("window_start")
test = pd.concat(test_parts).sort_values("window_start")

train.to_csv(TRAIN_OUT, index=False)
test.to_csv(TEST_OUT, index=False)

print("Train windows:", len(train), "| Test windows:", len(test))
print("\nTrain class counts:\n", train[TARGET].value_counts())
print("\nTest class counts:\n", test[TARGET].value_counts())
print("\nTime range per class in each split:")
print("TRAIN\n", train.groupby(TARGET)["window_start"].agg(["min", "max"]))
print("TEST\n", test.groupby(TARGET)["window_start"].agg(["min", "max"]))

# Baseline: how well would 'always predict the biggest class' do on the training data?
baseline = train[TARGET].value_counts(normalize=True).max()
print(f"\nAlways-predict-normal baseline accuracy (train): {baseline:.4f}")

# How many attack windows are tiny (the hard cases)?
attack_train = train[train[TARGET] == 1]
print("\nAttack windows in train by event_count (<=1, <=2, <=5):",
      (attack_train["event_count"] <= 1).sum(),
      (attack_train["event_count"] <= 2).sum(),
      (attack_train["event_count"] <= 5).sum(), "of", len(attack_train))

# Train the model on the TRAINING data only.
model = DecisionTreeClassifier(max_depth=4, class_weight="balanced", random_state=42)
model.fit(train[FEATURES], train[TARGET])

print(f"\nTraining accuracy: {model.score(train[FEATURES], train[TARGET]):.4f}")

print("\nThe learned rules:")
print(export_text(model, feature_names=FEATURES))

print("Feature importances:")
for name, value in sorted(zip(FEATURES, model.feature_importances_), key=lambda x: -x[1]):
    print(f"  {name}: {value:.3f}")

# Save the model together with its feature list so the detector uses the same schema.
MODEL_OUT.parent.mkdir(exist_ok=True)
joblib.dump({"model": model, "features": FEATURES}, MODEL_OUT)
print(f"\nSaved model to {MODEL_OUT}")