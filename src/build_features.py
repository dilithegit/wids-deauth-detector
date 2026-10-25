"""build_features.py - Phase 3: turn raw events into per-device time-window features."""
from pathlib import Path

import pandas as pd

RAW = Path("data/Aassociation-Disassociation_Dataset.csv")
OUT = Path("data/windows.csv")
WINDOW_SECONDS = 10  # length of each time window

df = pd.read_csv(RAW)

# Parse the text timestamps and put events in time order.
df["time"] = pd.to_datetime(df["@timestamp"], format="%b %d, %Y @ %H:%M:%S.%f")
df = df.sort_values("time").reset_index(drop=True)

# Turn the text columns into 0/1 numbers we can count.
df["is_disassoc"] = (df["association"] == "disassociated").astype(int)
df["is_attack"] = (df["dataType"] == "attack").astype(int)

# Round each event's time down to the start of its 10-second window.
df["window_start"] = df["time"].dt.floor(f"{WINDOW_SECONDS}s")

# One row per (device, window): count the events inside it.
win = (
    df.groupby(["mac_address", "window_start"])
    .agg(
        event_count=("is_disassoc", "size"),
        disassoc_count=("is_disassoc", "sum"),
        attack_rows=("is_attack", "sum"),   # used for the label only, NOT a feature
        first_time=("time", "min"),
        last_time=("time", "max"),
    )
    .reset_index()
)

# Features.
win["assoc_count"] = win["event_count"] - win["disassoc_count"]
win["disassoc_ratio"] = win["disassoc_count"] / win["event_count"]
win["events_per_second"] = win["event_count"] / WINDOW_SECONDS
win["burst_span_s"] = (win["last_time"] - win["first_time"]).dt.total_seconds()

# Label: 1 = attack window, 0 = normal window (majority of events).
win["label"] = (win["attack_rows"] > win["event_count"] / 2).astype(int)

FEATURES = ["event_count", "events_per_second", "disassoc_count",
            "assoc_count", "disassoc_ratio", "burst_span_s"]

# Keep the device and window time for the split and the alert log.
out = win[["mac_address", "window_start"] + FEATURES + ["label"]]
out.to_csv(OUT, index=False)

# ---- Checks ----
print("Windows built:", len(out))
print("\nClass balance (0 = normal, 1 = attack):")
print(out["label"].value_counts())

mixed = ((win["attack_rows"] > 0) & (win["attack_rows"] < win["event_count"])).sum()
print("\nMixed windows (contain both labels):", mixed)

print("\nTime range per label:")
print(out.groupby("label")["window_start"].agg(["min", "max", "count"]))

print("\nAverage feature values per label:")
print(out.groupby("label")[FEATURES].mean().round(3))

print("\nFirst 5 rows:")
print(out.head())
print(f"\nSaved to {OUT}")