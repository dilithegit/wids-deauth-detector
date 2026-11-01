"""build_awid_features.py - turn the AWID3 Deauth CSVs into 1-second window features.

Reads Deauth_21 .. Deauth_32 (the only files that contain attacks, so normal and
attack traffic come from the same stretch of the capture).
Writes data/awid_windows.csv

Note: "deauthentication" is subtype 12 of MANAGEMENT frames (type 0) only.
Subtype 12 of control frames (type 1) is CTS, which is ordinary traffic.
"""
import sys
from pathlib import Path

import pandas as pd

FOLDER = Path(r"C:\Users\ujubu\.cache\kagglehub\datasets\suumia\awid3-dataset\versions\1\CSV\1.Deauth")
FILES = range(21, 33)
WINDOW_S = 1
OUT = Path(__file__).resolve().parent.parent / "data" / "awid_windows.csv"
USECOLS = ["frame.time_epoch", "frame.len", "wlan.fc.type", "wlan.fc.subtype", "wlan.fc.protected",
           "wlan.bssid", "wlan.da", "wlan.fixed.reason_code", "Label"]

parts = []
for i in FILES:
    p = FOLDER / f"Deauth_{i}.csv"
    if not p.exists():
        sys.exit(f"Missing file: {p}")
    parts.append(pd.read_csv(p, usecols=USECOLS, low_memory=False))
    print(f"read Deauth_{i}.csv")
df = pd.concat(parts, ignore_index=True)

for c in ["frame.time_epoch", "frame.len", "wlan.fc.type", "wlan.fc.subtype", "wlan.fc.protected"]:
    df[c] = pd.to_numeric(df[c], errors="coerce")
df = df.dropna(subset=["frame.time_epoch"]).sort_values("frame.time_epoch").reset_index(drop=True)
print(f"\nframes: {len(df):,}  (Deauth label: {(df['Label'] == 'Deauth').sum():,})")

df["win"] = (df["frame.time_epoch"] // WINDOW_S).astype("int64")
df["bssid"] = df["wlan.bssid"].fillna("none").astype(str)
is_mgmt = df["wlan.fc.type"] == 0
df["is_deauth"] = is_mgmt & (df["wlan.fc.subtype"] == 12)
df["is_disassoc"] = is_mgmt & (df["wlan.fc.subtype"] == 10)
df["is_bcast"] = df["wlan.da"].astype(str).str.lower() == "ff:ff:ff:ff:ff:ff"
df["has_reason"] = df["wlan.fixed.reason_code"].notna()
df["is_prot"] = df["wlan.fc.protected"] == 1
df["is_attack"] = df["Label"] == "Deauth"

# Sanity check: how do the labels line up with real deauth frames?
print("\nReal deauth frames (management, subtype 12) by label:")
print(df.loc[df["is_deauth"], "Label"].value_counts().to_string())
print("Frames labelled Deauth that are NOT real deauth frames:",
      int((df["is_attack"] & ~df["is_deauth"]).sum()))

w = df.groupby(["win", "bssid"]).agg(
    window_start=("frame.time_epoch", "min"),
    frames=("is_deauth", "size"),
    deauth_count=("is_deauth", "sum"),
    disassoc_count=("is_disassoc", "sum"),
    bcast_count=("is_bcast", "sum"),
    unique_dest=("wlan.da", "nunique"),
    unique_reason=("wlan.fixed.reason_code", "nunique"),
    reason_count=("has_reason", "sum"),
    protected_count=("is_prot", "sum"),
    mean_len=("frame.len", "mean"),
    attack_frames=("is_attack", "sum"),
).reset_index()

w["frames_per_s"] = w["frames"] / WINDOW_S
w["deauth_per_s"] = w["deauth_count"] / WINDOW_S
w["deauth_share"] = w["deauth_count"] / w["frames"]
w["bcast_share"] = w["bcast_count"] / w["frames"]
w["reason_share"] = w["reason_count"] / w["frames"]
w["protected_share"] = w["protected_count"] / w["frames"]
w["label"] = (w["attack_frames"] > 0).astype(int)
w = w.sort_values("window_start").reset_index(drop=True)

OUT.parent.mkdir(exist_ok=True)
w.to_csv(OUT, index=False)

print(f"\nwindows: {len(w):,}")
print(w["label"].value_counts().rename({0: "normal", 1: "attack"}).to_string())
has_d = w["deauth_count"] > 0
print(f"\nwindows with at least 1 real deauth frame: {has_d.sum():,}  of which attack: {(has_d & (w['label'] == 1)).sum():,}")
print(f"mean frames per window: normal {w.loc[w.label == 0, 'frames'].mean():.1f} | attack {w.loc[w.label == 1, 'frames'].mean():.1f}")
print(f"\nWrote {OUT}")